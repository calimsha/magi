"""Builders and readers of a ledger on a temporary directory. A builder applies events through `EventStore.apply`, as
every writer does, so the store refuses in a set-up what it refuses in a run.

The sessions table is the runtime's to write in a run. Here `spawn` and `ret` write it, and a worker's event is
stamped from it (`stamp_of`), so a worker with no session there is refused.

A builder takes an open store. The readers that take an engagement directory (`row_of`, `rows_of`, `last_seq`) open
its ledger and close it again."""
import asyncio
import hashlib
from collections.abc import Sequence
from pathlib import Path
from unittest import mock

import pytest
from fixtures.engyaml import pair
from fixtures.tuned import tuned

from magi.clock import utc_stamp
from magi.runtime.ending import Ending, cause_of, opening
from magi.state import DB_NAME, EventStore, Refused, db
from magi.state import helpers as HS
from magi.state import rows as RW
from magi.state import runs as runs_mod
from magi.state import store as store_mod
from magi.state.models import Stamp
from magi.state.queries import note_lines


@pytest.fixture
def clock(monkeypatch):
    """The time the store and the run tables stamp: `clock("02:30")` sets it, on one day, and it starts at 00:00."""
    now = {"at": ""}

    def at(hhmm: str) -> None:
        now["at"] = f"2026-11-01T{hhmm}:00Z"
    for module in (store_mod, runs_mod):
        monkeypatch.setattr(module, "utc_stamp", lambda t=None: now["at"] if t is None else utc_stamp(t))
    at("00:00")
    return at


def init_event(type_: str = "lab", slug: str = "t", **keys) -> dict:
    """The `engagement.init` event of a `type_` engagement; `keys` are its other fields (`mode`, `container`)."""
    return {"kind": "engagement.init", "slug": slug, **pair(type_)._asdict(), **keys}


def mk(tmp_path, type_="lab", mode="ctf", slug="t", container="c") -> EventStore:
    s = EventStore(tmp_path, create=True)
    s.apply(init_event(type_, slug, mode=mode, container=container))
    return s


def knobs(s, **values):
    """Record control knob values as the settings sync does."""
    return s.apply_many([{"kind": "setting.set", "key": f"budgets.{k}", "value": v} for k, v in values.items()])


def private(path, **kw) -> EventStore:
    """A store with a cache of its own, as the store of another process has: it learns of what others write by reading
    the tables."""
    with mock.patch.object(store_mod, "_shared_cache", lambda p, keep: store_mod._Cache()):
        return EventStore(path, **kw)


def store_of(target) -> EventStore:
    """`target` when it is an open store, else the ledger of the engagement directory `target` opened."""
    return target if isinstance(target, EventStore) else EventStore(target)


def seed(target, *items: str) -> EventStore:
    """Seed the coverage rows `items`; returns the store."""
    s = store_of(target)
    s.apply({"kind": "coverage.seed", "items": list(items)})
    return s


def seeded_store(path, items=("h1",), *, type_: str = "lab", mode: str = "ctf") -> EventStore:
    """A fresh ledger at `path` whose coverage rows are `items`."""
    return seed(mk(path, type_, mode), *items)


def held_grant(s):
    """The grant in force on the ledger of `s`, else a new one: what a test that stands for the holder of the
    coordinator's lock writes with."""
    return store_mod._GRANTS.get(s._file) or s.grant()


def turned(planner, s, wake) -> None:
    """`planner`'s turn on `wake`, recorded as the holder of the coordinator's lock records it."""
    if events := asyncio.run(planner.turn(wake)).events:
        s.apply_many(events, grant=held_grant(s))


def promoted(s, eng, *names: str, why: str = "") -> list[str]:
    """`names` (hosts, or cluster keys for their first hosts) made targets as the operator's `inventory promote` makes
    them. A name it refuses fails the set-up. The deltas."""
    from magi.coordinator.targets import promotions
    events, refused = promotions(s, eng, names, why)
    assert not refused, refused
    return s.apply_many(events, actor="operator").deltas


def scope_promoted(s, eng, name: str, why: str = "") -> str:
    """`name` made a target as the operator's `scope promote` makes it, raising `Refused` as it does. The delta."""
    from magi.coordinator.targets import promotion
    return s.apply(promotion(s, eng, name, why), actor="operator")


def session_opened(s, si: str | None, worker: str, *, binding: str | None = None, session_id: str | None = None) -> None:
    """The handler session of `worker` on `si` opened in the sessions table, as the runtime opens it once its spawn is
    recorded. The store checks the stamp of that worker's records against it."""
    s.runs.upsert_session(worker_id=worker.removeprefix("worker:"), role="handler", binding=binding or "b",
                          session_id=session_id, status=runs_mod.WORKING, scope_item=si,
                          outcome=opening(s, "handler", si))


def session_closed(s, worker: str, ending: str | None = None) -> None:
    """The sessions row of `worker` closed with `ending`, as the runtime closes it after its row's return. A name that
    is no `Ending` counts as a hand-back."""
    wid = worker.removeprefix("worker:")
    if (row := s.runs.session_for_worker(wid)) is not None and row["status"] == runs_mod.WORKING:
        status = (Ending(ending) if ending in Ending else Ending.HANDBACK).stored_status(retired=False)
        s.runs.upsert_session(worker_id=wid, role=row["role"], binding=row["binding"], session_id=row["session_id"],
                              status=status, scope_item=row["scope_item"])


def spawn(s, si, objective="o", stop="s", **kw):
    """`handler.spawn` of `si`; one that names a `worker_id` opens that session's row in the sessions table."""
    out = s.apply({"kind": "handler.spawn", "scope_item": si, "objective": objective, "stop_condition": stop, **kw})
    if wid := kw.get("worker_id"):
        session_opened(s, si, wid, binding=kw.get("binding"), session_id=kw.get("session_id"))
    return out


def ret(s, si, **kw):
    """The return of `si`, which closes its session's row in the sessions table. An `ending` given with no `cause`
    gets the cause the harness gives that ending."""
    if kw.get("ending") and "cause" not in kw:
        kw["cause"] = cause_of(kw["ending"], refused=bool(kw.get("guardrail_blocked") or kw.get("refused_on")))
    h = next((h for h in s.state["handlers"] if h.get("scope_item") == si and h.get("status") == "active"), None)
    out = s.apply({"kind": "handler.return", "scope_item": si, "status": kw.pop("status", "idle"), **kw})
    if h is not None and h.get("worker_id"):
        session_closed(s, h["worker_id"], kw.get("ending"))
    return out


def stamp_of(s, actor: str | None) -> Stamp | None:
    """The stamp the hub puts on a worker's records, read from its sessions row; None for any other actor. A worker
    with no such row gets one the store refuses."""
    if not actor or not actor.startswith("worker:"):
        return None
    row = s.runs.session_for_worker(actor.removeprefix("worker:")) or {}
    return Stamp(session=actor, role=row.get("role") or "handler", row=row.get("scope_item") or None)


def as_worker(s, event, actor: str) -> str:
    """`event` applied as worker `actor`, as a tool of its session records it."""
    return s.apply(event, actor=actor, stamp=stamp_of(s, actor))


def cleaned(s, si: str, *items: dict) -> list[str]:
    """Cleanup items recorded on row `si` by its active worker, or by one spawned for them; their ids. An item given
    as `status: resolved` is recorded owed, then resolved."""
    active = next((h for h in s.state["handlers"] if h.get("scope_item") == si and h.get("status") == "active"), None)
    assert active is None or active.get("worker_id"), f"the session active on {si} names no worker to record cleanup"
    worker = active["worker_id"] if active else "worker:cleaner"
    if active is None:
        spawn(s, si, "leave the target as found", "its loose ends recorded", worker_id=worker)
    ids = []
    for item in items:
        resolved = item.get("status") == "resolved"
        as_worker(s, {k: v for k, v in {**item, "kind": "cleanup.add"}.items() if not (resolved and k == "status")},
                  worker)
        cid = s.state["cleanup"][-1]["id"]
        if resolved:
            if item.get("cleanup_kind") == "artifact":     # its removal takes the operator's approval first
                s.apply({"kind": "cleanup.set", "id": cid, "removal_decision": "approved"})
            as_worker(s, {"kind": "cleanup.set", "id": cid, "status": "resolved"}, worker)
        ids.append(cid)
    if active is None:
        ret(s, si)
    return ids


def attempt_event(si, facet, outcome=None, **kw) -> dict:
    return {"kind": "attempt", "scope_item": si, "facet": facet, **({"outcome": outcome} if outcome else {}), **kw}


def attempt(s, si, facet, outcome=None, *, actor: str | None = "worker:w1", **kw) -> str:
    """Apply `attempt_event(...)` as `actor`. None is a session the suite seeds for the write
    (`conftest.grant_to_tests`)."""
    return s.apply(attempt_event(si, facet, outcome, **kw), actor=actor, stamp=stamp_of(s, actor))


def tries(s, si, n, outcome="failed"):
    """`n` attempts on `si` as the store counts them, each on a subject of its own (none reaches the per-facet cap)."""
    base = sum(1 for a in s.state.get("attempts") or () if a["scope_item"] == si)
    for i in range(n):
        attempt(s, si, f"try {base + i}", outcome, actor=None)


def row(s, si):
    return next(r for r in s.state["coverage"] if r["scope_item"] == si)


def refused(s, ev, match=None):
    """The store refuses `ev`, applied as the actor it names, a worker's with its session's stamp."""
    actor = ev.get("actor") if isinstance(ev, dict) else None
    with pytest.raises(Refused, match=match):
        s.apply(ev, actor=actor, stamp=stamp_of(s, actor))


def refused_spawn(s, si, match=None, **kw):
    """The store refuses this `handler.spawn` of `si`."""
    refused(s, {"kind": "handler.spawn", "scope_item": si, "objective": "o", "stop_condition": "s", **kw}, match)


def gated_store(tmp_path, *items) -> EventStore:
    """A supervised client ledger (its secret gate on) with coverage rows `items` seeded."""
    s = mk(tmp_path, type_="client", mode="supervised")
    if items:
        seed(s, *items)
    return s


NOBODYS, CLIENTS = [{"kind": "judgement"}], [{"kind": "judgement", "of": "client"}]       # what one condition waits for


def deadend(target="h1", kind="structural", **kw) -> dict:
    """A `deadend.add` event on `target`; `kw` override its fields. Its conditions wait for nobody's judgement unless `awaits` says
    otherwise."""
    return {"kind": "deadend.add", "objective": "sqli on /login", "failure_signature": "waf 403", "target": target,
            "deadend_kind": kind, **({"awaits": NOBODYS * len(kw["unless"])} if kw.get("unless") else {}), **kw}


def finding_event(si: str, name: str, root_cause: str, severity: str = "medium", **kw) -> dict:
    """The `finding.add` of draft `findings/<host of si>-<name>.md` on row `si`, its evidence at
    `evidence/<name>.txt`."""
    host = si.split("#")[0]
    return {"kind": "finding.add", "title": name, "severity": severity, "draft": f"findings/{host}-{name}.md",
            "artifact": f"evidence/{name}.txt", "scope_item": si, "root_cause": root_cause, **kw}


def proof_checked(s, draft: str, proof: dict, *, digest: str = "0" * 64, grade: str = "reached", **fields) -> None:
    """The coordinator's record that it checked the pointer `proof` of `draft` at `digest` and graded it `grade`."""
    s.apply({"kind": "finding.proof", "draft": draft, "proof": proof, "state": "checked", "digest": digest,
             "grade": grade, **fields})


ALICE, BOB = "evidence/provided/alice.password", "evidence/provided/bob.password"


def provided(s, *names, on="10.0.0.5", sharing=None) -> None:
    """An approved password account the operator provides for each of `names`, suspected on `on`. That host is put in
    scope first, since a run's provided credentials name entries of the scope."""
    if not any(x["section"] == "in" and x["value"] == on for x in s.state.get("scope") or ()):
        s.apply({"kind": "scope.add", "section": "in", "entry_kind": "host", "value": on, "source": "engagement.yaml"})
    for n in names:
        ref = f"evidence/provided/{n}.password"
        s.apply_many([{"kind": "cred.set", "cred": ref, "type": "password", "username": n, "found_on": "provided",
                       "suspected_on": [on]},
                      {"kind": "account.set", "cred": ref, "status": "approved",
                       **({"sharing": sharing} if sharing else {})}])


def came_of(cred: str, *hosts: str, answer: str = "opened", accounts: Sequence[str] = (), **fields) -> dict:
    """What came of the logins of `cred` on `hosts`: as a tool printed it of `accounts`, else as the harness's login check says it,
    whose account is the one the credential is recorded for."""
    return {"kind": "login.seen", "basis": "stdout" if accounts else "check", "cred": cred, "service": "ssh",
            "answers": {answer: {h: [*accounts] for h in hosts}}, **fields}


def session_says(answer: str, *hosts: str, accounts: Sequence[str] = (), **fields) -> dict:
    """What a session says came of a login on `hosts`, by `cred` or as `accounts`: applied `as_worker`."""
    return {"kind": "login.seen", "basis": "word", "answers": {answer: {h: [*accounts] for h in hosts}}, **fields}


def gate_open(s, si, next_step, gate_kind="state-change", *, actor=None, **kw) -> str:
    """A `gate_kind` gate on `si` for `next_step`, opened by `actor` (None: the coordinator)."""
    ev = {"kind": "gate.open", "scope_item": si, "gate_kind": gate_kind, "next_step": next_step, **kw}
    return s.apply(ev, actor=actor, stamp=stamp_of(s, actor))


def gate_decide(s, si, status, next_step=None, *, actor=None, **kw) -> str:
    """A gate of `si` decided `status`, the one of `next_step` when given, by `actor` (None: the coordinator)."""
    ev = {"kind": "gate.decide", "scope_item": si, "status": status, **({"next_step": next_step} if next_step else {}), **kw}
    return s.apply(ev, actor=actor)


def on_one_host(s, host="10.0.0.5", n=2) -> list[str]:
    """Seed `n` rows of one host: `host`, then a web application of it per port from 8080. They share its accounts and
    its ceiling of sessions (`max_handlers_per_host`)."""
    rows = [host, *(f"http://{host}:{8079 + k}" for k in range(1, n))]
    seed(s, *rows)
    return rows


def host_lead(s, host, site, actor="operator", **kw) -> str:
    """A lead of `host` at `site`, recorded by `actor` (a worker's on its own row); returns its id."""
    ev = {"kind": "lead.add", "claim": f"the input at {site} is a way in", "saw": f"an odd reply at {site}", "site": site, **kw}
    said = as_worker(s, ev, actor) if actor.startswith("worker:") else s.apply({**ev, "scope_item": host}, actor=actor)
    return said.split()[1]


def lead_rows(s, host, *leads):
    """A row of `host` for each lead id of `leads`, as the coordinator records one; returns the rows' keys."""
    slugs = [x.lower() for x in leads]
    s.apply({"kind": "coverage.tracks", "scope_item": host, "tracks": slugs,
             "added": {x.lower(): f"lead {x}" for x in leads}}, actor="coordinator")
    return [f"{host}#{x}" for x in slugs]


REPO = "git.example/acme/app"           # the repository `audited` scopes by default


def audited(s, *repos, cap=None):
    """Scope and seed each of `repos` (default REPO) as a pinned repository; `cap`: how many audit surfaces one may
    hold."""
    for repo in repos or (REPO,):
        s.apply({"kind": "scope.add", "section": "in", "entry_kind": "repo", "value": repo, "commit": "0" * 40,
                 "source": "engagement.yaml"})
        seed(s, repo)
    if cap is not None:
        tuned("state.tracks.SURFACES_MAX", cap)


def surfaces(s, repo, *slugs):
    """The audit surfaces `slugs` of `repo`, each added with a reason; returns their rows' keys."""
    s.apply({"kind": "coverage.tracks", "scope_item": repo, "tracks": list(slugs),
             "added": {x: f"the scout's map calls for {x}" for x in slugs}})
    return [f"{repo}#{x}" for x in slugs]


def cut(s, *slugs, repo=REPO):
    """Scope and seed the repository `repo` and cut it into its audit surfaces `slugs`; returns their rows' keys."""
    audited(s, repo)
    return surfaces(s, repo, *slugs)


def helper_session(s, role, si, worker_id=None):
    """A working `role` session (scout, screen) on `si`, for `worker:<worker_id>` to record as."""
    s.runs.upsert_session(worker_id=worker_id or f"{role}-1", role=role, binding="b", session_id=f"{role}-sess",
                          status="working", scope_item=si)


def _declared(si: str, per: str, words: str, name: str, **closes) -> dict:
    return {"kind": "facet.open", "scope_item": si, "declared": f"cve-research/{name}",
            "subject": {"per": per, "key": words.lower(), "label": words}, **closes, "title": name, "phase": "foothold",
            "do": "do it", "skill": "cve-research", "digest": "b" * 8}


def product_facet(s, si: str, words: str) -> str:
    """The lookup facet of product `words` opened on row `si`; its id."""
    s.apply(_declared(si, "product", words, "advisory-lookup", closes={"record": "research"}), actor="coordinator")
    return row(s, si)["facets"][-1]["id"]


def cve_facet(s, si: str, cve: str) -> str:
    """The facet about CVE `cve`, closed by an attempt, opened on row `si`; its id."""
    s.apply(_declared(si, "cve", cve, "cve-settled"), actor="coordinator")
    return row(s, si)["facets"][-1]["id"]


def step_facet(s, si: str) -> str:
    """The declared step a planner's stage of row `si` works, opened on the row the first time; its id."""
    if (held := next((f["id"] for f in row(s, si).get("facets") or () if f.get("declared") == "web-recon/step"), None)):
        return held
    s.apply({"kind": "facet.open", "scope_item": si, "declared": "web-recon/step", "subject": {"per": "row"},
             "title": "the step", "phase": "recon", "do": "do it", "skill": "web-recon", "digest": "c" * 8},
            actor="coordinator")
    return row(s, si)["facets"][-1]["id"]


def planned(s, si: str, **fields) -> tuple[int, str]:
    """The planner's stage of row `si` as its turn records it: a `replace` that names the facet it works. Returns the
    ledger position it was recorded after and the store's line of it."""
    facet = step_facet(s, si)
    at = s.state["last_seq"]
    return at, s.apply({"kind": "coverage.stage", "scope_item": si, "how": "replace", "facets": [facet], **fields},
                       actor="planner")


def cve_fact(host: str, cve: str, exploit: str = "poc") -> dict:
    """The `map.upsert_host` that records CVE `cve` on `host`, with no fetched file."""
    return {"kind": "map.upsert_host", "host": host, "source": f"https://www.cve.org/CVERecord?id={cve}",
            "facts": [{"what": cve, "value": f"range: 1.0 - 1.26.2; exploit: {exploit}"}]}


def looked(s, si: str, fids: list[str], *cves: dict, ending: str = "handback", researched=("P1",)) -> str:
    """A cve booking of row `si` for facets `fids`, whose session records `cves`, returned with `ending`; its id."""
    s.apply({"kind": "helper.spawn", "role": "cve", "scope_item": si,
             "asked": {"task": "look up", "facets": HS.listed([{"id": f} for f in fids])}}, actor="coordinator")
    hid = HS.bookings(s.state, si)[-1]["id"]
    worker = f"cve-{len(HS.bookings(s.state))}"
    helper_session(s, "cve", si, worker)
    for ev in cves:
        as_worker(s, ev, f"worker:{worker}")
    s.apply({"kind": "helper.return", "id": hid, "scope_item": si, "ending": ending, "cause": "work",
             "researched": list(researched) if ending == "handback" else [], "sessions": [worker]}, actor="coordinator")
    return hid


def instanced(s) -> dict[str, dict]:
    """The findings of store `s` by id, each with its instances: the snapshot's rows hold only a summary of them."""
    return {f["id"]: f for f in s.instances.attached(s.state["findings"])}


def folded(s) -> tuple[dict, dict]:
    """`s`'s snapshot whole, its map's hosts and components and its findings' instances included: what `replay`
    folds."""
    st, mp = s.snapshot()
    return {**st, "findings": s.instances.attached(st["findings"])}, dict(RW.materialised(mp))


def reopened(s, path, **kw) -> EventStore:
    """Close `s` and open the ledger at `path` again, whose snapshot must be the same and verify. Returns the new
    store."""
    before = folded(s)
    s.close()
    s2 = EventStore(path, **kw)
    assert folded(s2) == before and s2.verify()
    return s2


def on_a_line(text: str, *tokens: str) -> bool:
    """Some line of `text` carries every token, so a test leaves the wording around them free."""
    return any(all(t in ln for t in tokens) for ln in text.splitlines())


def each_line(lines: Sequence[str], *tokens: Sequence[str]) -> bool:
    """The `lines` are as many as the entries of `tokens`, each carrying every token of its entry."""
    return len(lines) == len(tokens) and all(t in ln for ln, held in zip(lines, tokens, strict=True) for t in held)


def hops(s) -> list[tuple[str, str, str]]:
    """The hops the ledger recorded, as (hop, from_binding, binding)."""
    return [(h["hop"], h["from_binding"], h["binding"]) for h in s.state["hops"]]


def last_seq(d) -> int:
    s = EventStore(d)
    try:
        return s.state["last_seq"]
    finally:
        s.close()


def folds(monkeypatch) -> list[None]:
    """A list that gains an entry each time a store reads a ledger's tables into a snapshot, in place of answering
    from the one it holds."""
    seen: list[None] = []
    real = db.snapshot

    def counted(*args, **kwargs):
        seen.append(None)
        return real(*args, **kwargs)
    monkeypatch.setattr(db, "snapshot", counted)
    return seen


def ledger_digest(d) -> str:
    """The sha256 of the ledger file of `d`: the same digest after a read means the read wrote nothing to it."""
    return hashlib.sha256((Path(d) / DB_NAME).read_bytes()).hexdigest()


def row_of(d, si: str | None = None) -> dict:
    """The coverage row of `si` in the ledger of `d`, its first row when `si` is not given."""
    rows = rows_of(d)
    return next(iter(rows.values())) if si is None else rows[si]


def rows_of(d) -> dict[str, dict]:
    """The coverage rows in the ledger of `d` by scope item."""
    with EventStore(d) as s:
        return {r["scope_item"]: r for r in s.state["coverage"]}


def hops_of(d, kind: str | None = None) -> list[dict]:
    """The hop records (fallback, stuck-escalation, ...) in the ledger of `d`, those of `kind` when given."""
    with EventStore(d) as s:
        return [h for h in s.state.get("hops") or [] if kind is None or h["hop"] == kind]


def notes(s) -> str:
    """The ledger's note lines as the text lenses show them."""
    return "\n".join(map(str, note_lines(s)))


def journal(s, category: str | None = None) -> list[dict]:
    """The ledger's journal entries, those of `category` when given, oldest first."""
    return [e for e in s.log.events(kinds=("journal",)) if category is None or e["category"] == category]


def notes_of(d) -> str:
    with EventStore(d) as s:
        return notes(s)


def journal_of(d, category: str | None = None) -> list[dict]:
    with EventStore(d) as s:
        return journal(s, category)
