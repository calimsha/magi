"""The synthetic engagements the scale tests measure, deterministic ledgers whose every count grows with the
scale. `build` makes the one of many rows (`UNIT`): the first `rows` hosts are rows, the others map hosts no
row names. `build_named` makes the surface scope.in names host by host (`NAMED`): one row, its members
assets admitted from the inventory."""
import hashlib
import random
import shutil
from pathlib import Path

from fixtures.engyaml import amend_engagement, new_engagement
from fixtures.ledger_seed import came_of

from magi.state import EventStore

# what scale 1 holds; a scale multiplies each count. Findings carry 0..MAX_INSTANCES instances (a finding's instances are
# recorded as `finding.add` of the same root cause on the same host).
UNIT = {"hosts": 1500, "inventory": 750, "rows": 200, "findings": 100, "gates": 200, "creds": 200, "journal": 500,
        "closed": 40, "dead_ends": 20, "waits": 40}
MAX_INSTANCES = 30
SLUG = "box1"
ENGAGEMENT = "labs/box1"
NAMED = 1250          # the hosts scope.in names at scale 1, one in five an address


def host(i: int) -> str:
    """The i-th host address, unique."""
    return f"10.{1 + i // 62500}.{(i // 250) % 250}.{i % 250 + 1}"


def counts(scale: int) -> dict[str, int]:
    return {k: v * scale for k, v in UNIT.items()}


def waits(k: int, i: int) -> dict:
    """What the k-th waiting condition, of a dead end of the i-th host, waits for: by turns a right on it, a port of it, a host
    in scope and a right of a realm; every other host by its name. Nothing of the seed meets one."""
    on = host(i) if k // 4 % 2 else f"h{i}.corp.example.com"
    return ({"kind": "right", "host": on, "right": "administers"}, {"kind": "port", "host": on, "port": 8443},
            {"kind": "scope", "host": f"172.16.{k // 250}.{k % 250 + 1}"}, {"kind": "right", "realm": f"d{k}.test"})[k % 4]


def build(root: Path, scale: int) -> Path:
    """Build the engagement at `root/labs/box1` for `scale` and return its directory. Supervised lab: a gate waits for
    the operator; scope is 10.0.0.0/8 and *.corp.example.com."""
    if root.exists():
        shutil.rmtree(root)
    d = new_engagement(root / ENGAGEMENT, SLUG, "lab", mode="supervised",
                       scope=[{"kind": "cidr", "value": "10.0.0.0/8"}, {"kind": "domain", "value": "*.corp.example.com"}])
    n = counts(scale)
    rnd = random.Random(7)
    H = [host(i) for i in range(n["hosts"])]
    with EventStore(d) as s:
        def batches(evs: list[dict], size: int = 200, **kw) -> None:
            for i in range(0, len(evs), size):
                s.apply_many(evs[i:i + size], **kw)
        rows = n["rows"]
        batches([{"kind": "coverage.seed", "items": H[i:min(i + 100, rows)]} for i in range(0, rows, 100)])
        batches([{"kind": "map.upsert_host", "host": h, "hostnames": [f"h{i}.corp.example.com"],
                  "ports": [f"22/tcp:ssh:OpenSSH:9.{i % 9}", f"{80 + i % 5}/tcp:http:nginx:1.2{i % 7}"],
                  "facts": [f"os=linux{i % 4}|banner", f"role=web{i % 11}"]} for i, h in enumerate(H)], actor="coordinator")
        batches([{"kind": "inventory.upsert", "asset": f"app{i}.corp.example.com" if i % 2 else H[n["hosts"] - 1 - i],
                  "resolves_to": [H[i % n["hosts"]]], "sources": ["dns"], "cls": "unknown"}
                 for i in range(n["inventory"])], actor="coordinator")
        for i in range(0, rows, 10):               # a tenth of the rows were worked: a handler row each
            s.apply({"kind": "handler.spawn", "scope_item": H[i], "objective": "o", "stop_condition": "s",
                     "worker_id": f"worker:h{i}", "session_id": f"sess{i}"})
            s.apply({"kind": "handler.return", "scope_item": H[i], "status": "idle", "work_calls": 3,
                     "summary": "did", "session_id": f"sess{i}"})
        evs = []
        for f in range(n["findings"]):
            home, rc = H[rnd.randrange(rows)], f"rc-{f}"
            evs.append({"kind": "finding.add", "title": f"finding {f}", "severity": rnd.choice(["critical", "high", "medium", "low"]),
                        "draft": f"findings/{f}-main.md", "artifact": f"evidence/{f}.txt", "scope_item": home, "root_cause": rc})
            evs += [{"kind": "finding.add", "title": f"finding {f} inst {k}", "severity": "medium",
                     "draft": f"findings/{f}-i{k}.md", "artifact": f"evidence/{f}-{k}.txt", "scope_item": home,
                     "root_cause": rc, "affected": f"/p{k}"} for k in range(rnd.randint(0, MAX_INSTANCES))]
        batches(evs, 100)
        for i in range(n["gates"]):                # a gate per row: the odd ones decided and settled, the even ones pending
            si = H[i % rows]
            s.apply({"kind": "gate.open", "scope_item": si, "gate_kind": "state-change", "next_step": f"step {i}"})
            if i % 2:
                s.apply({"kind": "gate.decide", "scope_item": si, "status": "approved", "next_step": f"step {i}"}, actor="operator")
                s.apply({"kind": "gate.close", "scope_item": si, "next_step": f"step {i}"})
        # the closed rows: odd (their gate is settled) rows of the upper half that no path of the gate takes (`scale_paths`
        # works the first rows, `hosts[101]` and the last ten)
        shut = [i for i in range(rows // 2 + 3, rows - 10) if i % 2][:n["closed"]]
        closed = [H[i] for i in shut]
        # every other credential logs in on a closed row, recorded before the row closes, so nothing reopens it; so is
        # each met dead end (a conditional one of a closed row, its condition met by a map fact before the close)
        batches([{"kind": "cred.set", "cred": f"evidence/creds/u{i}.password", "type": "password", "username": f"user{i}",
                  "found_on": H[i % n["hosts"]], "suspected_on": [H[(i * 7) % n["hosts"]]]} for i in range(n["creds"])])
        batches([came_of(f"evidence/creds/u{i}.password", closed[i // 2 % len(closed)]) for i in range(0, n["creds"], 2)])
        for k in range(n["dead_ends"]):
            s.apply({"kind": "deadend.add", "objective": f"reach {k}", "failure_signature": "refused", "target": closed[k],
                     "deadend_kind": "structural", "unless": ["a banner names the build"], "awaits": [{"kind": "judgement"}],
                     "facet": f"f{k}", "severity": "medium"})
            s.apply({"kind": "deadend.meet", "deadend": f"DE-{k + 1}", "condition": 1, "fact": "role",
                     "on": closed[k]}, actor="planner")
        for k in range(n["waits"]):
            i = shut[k % len(shut)]
            s.apply({"kind": "deadend.add", "objective": f"wait {k}", "failure_signature": "refused", "target": H[i],
                     "deadend_kind": "structural", "unless": ["the way is open"], "awaits": [waits(k, i)], "facet": f"w{k}",
                     "severity": "medium"})
        batches([{"kind": "coverage.close", "scope_item": h, "state": "covered", "verdict": "clean", "note": "x"}
                 for h in closed])
        batches([{"kind": "journal", "category": "run", "scope_item": H[i % rows], "text": f"journal line {i}"}
                 for i in range(n["journal"])])
    return d


def named(i: int) -> str:
    """The i-th host scope.in names: a name, every fifth an address. One in ten is a name made by a machine, which a
    secret detector stops at until it reads past the targets' names."""
    label = hashlib.md5(str(i).encode()).hexdigest() if i % 10 == 1 else f"h{i}"
    return f"{label}.surface{i % 40}.example.com" if i % 5 else routable(i)


def routable(i: int) -> str:
    """The address of the i-th named host, unique."""
    return f"20.{1 + i // 62500}.{(i // 250) % 250}.{i % 250 + 1}"


LOGINS = 8            # the accounts tried on each named host
SESSION_USES = 5      # the uses of a credential one session makes; the sessions grow with the scale


def logins(scale: int) -> list[dict]:
    """What the logins of a sprayed surface leave, on the ledger of the named hosts: `LOGINS` accounts of eight domains on
    each, half of them with a recorded credential, each second host by its name, and one session a host that used one."""
    n, at = NAMED * scale, lambda i, by: named(i) if (i + by) % 2 else routable(i)
    out: list[dict] = [{"kind": "cred.set", "cred": f"loot/c{k}.txt", "type": "password", "username": f"D{k}\\user{k}", "found_on": named(0)}
                       for k in range(LOGINS)]
    out += [{"kind": "directory.upsert", "domain": f"d{k}.test", "netbios": f"D{k}", "hosts": [routable(k)]} for k in range(LOGINS)]
    out += [{"kind": "login.seen", "job": f"spray{k}", "part": start, "realm": f"d{k}" if start % 2000 else f"d{k}.test", "service": "smb",
             "cred": f"loot/c{k}.txt" if k % 2 else "", "answers": {("admin", "opened", "runs", "refused")[k % 4]: {
                 at(i, k): [f"user{k}"] for i in range(start, min(start + 1000, n))}}}
            for k in range(LOGINS) for start in range(0, n, 1000)]
    return out + [{"kind": "cred.use", "cred": f"loot/c{(w + u) % LOGINS}.txt", "scope_item": named(w), "worker": f"w{w}",
                   "target": at((w * 7 + u) % n, u)} for w in range(n) for u in range(SESSION_USES)]


def named_engagement(d: Path, scale: int) -> Path:
    """A client's engagement at `d` whose scope.in names `NAMED` hosts times `scale`, admitted from the inventory."""
    new_engagement(d, d.name, "client", mode="supervised",
                   scope=[{"kind": "host", "value": named(i)} for i in range(NAMED * scale)])
    return amend_engagement(d, admission="inventory")


def build_named(root: Path, scale: int) -> Path:
    """Build `root/labs/box1` of the named hosts and return it: seeded by a coordinator, each host mapped with a
    web and an SSH port, five to a page."""
    from fixtures.coordinator import DELIV, FakeRuntime, coordinator

    from magi.coordinator import seeding as SD
    d, n = named_engagement(root / ENGAGEMENT, scale), NAMED * scale
    c = coordinator(d, FakeRuntime(lambda role, call: {}), DELIV)
    try:
        SD.seed(c)
        c.scan_checklists()
        found = []
        for i in range(n):
            page = "".join(chr(97 + int(x)) for x in str(i // 5))
            answers = {"what": f"https://{named(i)}", "value": f"status 200, title {page}, tech nginx", "method": "httpx"}
            found.append({"kind": "map.upsert_host", "host": routable(i), "hostnames": [named(i)] if i % 5 else [],
                          "ports": ["443/tcp:https:nginx:1.2", "22/tcp:ssh:OpenSSH:9"], "facts": [answers], "run": "ext-web"})
            if i % 5:
                found.append({"kind": "inventory.upsert", "asset": named(i), "resolves_to": [routable(i)],
                              "sources": ["dnsx"], "run": "ext-resolve"})
        for i in range(0, len(found), 200):
            c.store.apply_many(found[i:i + 200], actor="coordinator")
    finally:
        c.close()
    return d
