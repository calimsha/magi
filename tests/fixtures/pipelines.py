"""What the pipeline tests share: a pod that records the jobs it is asked to start, a scout's context, and ledger
records as the runs of the shipped pipelines leave them."""
from collections import Counter
from pathlib import Path
from typing import Any

from fixtures.pod import MemoryPod
from fixtures.scope import scope_check
from fixtures.worker import worker_ctx

from magi.engagement import artifacts as AF
from magi.exec.pipelines import Pipeline, Policy
from magi.exec.scope import ScopeCheck
from magi.mcp.tools_pipelines import PipelineTools
from magi.mcp.worker import WorkerContext
from magi.state import EventStore
from magi.state import artifacts as SA
from magi.state import tracks as TR


class JobPod(MemoryPod):
    """A `MemoryPod` that starts no job but records it: (command, cwd, worker, label)."""

    def __init__(self) -> None:
        super().__init__()
        self.jobs: list[tuple[str, str, str, str]] = []

    def job_start(self, command: str, cwd: str = "/workspace", worker_id: str = "operator", label: str = "") -> str:
        self.jobs.append((command, cwd, worker_id, label))
        return f"j{len(self.jobs)}"


SCOPE_IN = ("domain *.acme.test", "cidr 10.0.0.0/24")
SCOPE_OUT = ("host dev.acme.test", "host 10.0.0.9", "cidr 10.0.0.128/25")


def scope(*inside: str, out: tuple[str, ...] = SCOPE_OUT) -> ScopeCheck:
    """A scope check over `inside` less `out`, whose names are public."""
    return scope_check(*(inside or SCOPE_IN), out=out, names="public")


def scout(tmp_path, policy: Policy | None = None, *inside: str, out: tuple[str, ...] = SCOPE_OUT,
          row: str = "*.acme.test") -> WorkerContext:
    """A context of the scout `scout-1` on coverage row `row`, whose seed is what it starts a pipeline on."""
    ctx = worker_ctx(tmp_path, "scout", worker_id="scout-1", row=row)
    ctx.scope = scope(*inside, out=out)
    if policy is not None:
        ctx.pipeline_policy = policy
    return ctx


def scope_of(ctx: WorkerContext) -> ScopeCheck:
    assert ctx.scope is not None
    return ctx.scope


def inventory(store: EventStore, asset: str, **fields: Any) -> None:
    """Asset `asset` as `ext-resolve`'s run records one."""
    store.apply({"kind": "inventory.upsert", "asset": asset, "run": "ext-resolve", **fields})


def answered(store: EventStore, host: str, *urls: str, reply: str = "status 200, content-type text/html") -> None:
    """Map host `host` with each of `urls` as an httpx probe of `ext-web`'s run that got `reply`, which starts with
    the status as `ingest/httpx.py` writes it."""
    store.apply({"kind": "map.upsert_host", "host": host, "run": "ext-web",
                 "facts": [{"what": u, "value": reply, "method": "httpx"} for u in urls]})


def ships(store: EventStore, row: str, host: str, *endpoints: str, product: str = "jenkins", seed: str = "") -> None:
    """What the census of seed row `row` leaves of `host`, each of its `endpoints` (a URL or `host:port`) of a
    `product` whose default login may be tried."""
    for e in endpoints:
        if "://" in e:
            answered(store, host, f"{e}/", reply=f"status 200, tech {product}")
        else:
            store.apply({"kind": "map.upsert_host", "host": host, "run": "int-ports", "ports": [
                {"port": int(e.rpartition(":")[2]), "state": "open", "service": "unknown", "product": product}]})
        store.apply({"kind": "map.upsert_host", "host": host, "run": "ext-detect", "facts": [
            {"what": f"default-login {e}", "value": f"none tried, product {product}, to-try {product}, logins 2, of-account 2", "method": "nuclei"}]})
    store.apply({"kind": "pipeline.run", "scope_item": row, "pipeline": "ext-detect", "seed": seed or row, "status": "ended", "exit": 0})


def host(store: EventStore, address: str, *ports: str, names: tuple[str, ...] = ()) -> None:
    """Map host `address` with `ports` ("PORT[/proto][:service[:product[:version]]]") open, as from `int-ports`; of a
    spec, the port and the service alone are kept."""
    store.apply({"kind": "map.upsert_host", "host": address, "run": "int-ports", "hostnames": list(names),
                 "ports": [{"port": int(spec.split("/")[0].split(":")[0]), "state": "open",
                            "service": (spec.split(":") + [""])[1] or None} for spec in ports]})


def pipeline_file(root: Path, name: str, text: str) -> Path:
    """`text` written as `<root>/<name>.yaml`; `root` is made."""
    root.mkdir(parents=True, exist_ok=True)
    path = root / f"{name}.yaml"
    path.write_text(text)
    return path


def left_table(store: EventStore, pipeline: str, row: str, *lines: str, code: int = 0, subject: str = "",
               account: str = "") -> str:
    """A run of `pipeline` on row `row` that ended with exit `code` and left a table, kept and recorded as the harness
    keeps one: its hash. `lines` are split at blanks, the first the column names."""
    text = "".join("\t".join(x.split(" ")) + "\n" for x in lines)
    stored = AF.copy_in(store.dir, "table", [text.encode()])
    path = f"/workspace/recon/{pipeline}{subject.replace('/', '-')}{account.replace('/', '-')}/inputs.tsv"
    store.apply({"kind": "artifact.recorded", "hash": stored.hash, "artifact_kind": "table", "size": stored.size,
                 "name": path, "source": "job j0: jq", "covers": [row], "rules": 1, "count": len(lines) - 1})
    store.apply({"kind": "pipeline.run", "scope_item": row, "pipeline": pipeline, "seed": row, "subject": subject,
                 "cred": account, "status": "ended", "exit": code, "table": stored.hash, "path": path})
    return stored.hash


def known_table(store: EventStore, host: str, port: str, what: str, *lines: str) -> str:
    """A known table of `host` on `port` (`any`: its lines name no origin) read from `what`, recorded as the harness
    records one: its hash. `lines` as `left_table`'s, `state` last with `_` for a blank."""
    states = Counter(x.rpartition(" ")[2].replace("_", " ") for x in lines[1:])
    text = "".join("\t".join([*fields, state.replace("_", " ")]) + "\n" for x in lines for *fields, state in [x.split(" ")])
    stored = AF.copy_in(store.dir, "table", [text.encode()])
    store.apply({"kind": "artifact.recorded", "hash": stored.hash, "artifact_kind": "table", "size": stored.size,
                 "name": SA.field(what), "source": "known endpoints", "covers": [host], "rules": 1,
                 "count": len(lines) - 1, "counts": dict(states)})
    store.apply({"kind": "endpoints.read", "source": f"{host} {port} {what}", "tables": [
        {"host": host, "port": port, "what": SA.field(what), "artifact": stored.hash}]})
    return stored.hash


def settled_look(tools: PipelineTools, p: Pipeline, subject: str = "", account: str = "") -> str:
    """A host's first look is over: in place of `tools_pipelines.start`, a run of `p` that ended with exit 0 and a
    table with no line."""
    left_table(tools.ctx.store, p.name, TR.host_of(tools.ctx.scope_item or ""), "host", subject=subject, account=account)
    return ""
