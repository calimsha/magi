"""The package layering of src/magi, read from the source: no package imports one above it, at module level or inside a
function (a function-local import may defer start-up cost, never dodge the order). docs/architecture.md states the
order; ALLOWED lists the permitted exceptions, each with the rule that permits it. Within a package no import cycle
breaks the import of a module a fresh interpreter loads first. A program is code, wherever it runs: `content/` holds none."""
import ast
import os
import re
import subprocess
import sys
from functools import cache
from pathlib import Path

from fixtures.content import CONTENT, SRC
from fixtures.source import module_of, targets

from magi.exec.pipelines import load_pipelines
from magi.exec.programs import PROGRAMS

# lowest first; packages on one layer may not import each other
LAYERS = [{"config"}, {"state"}, {"engagement"}, {"exec", "pods", "skills", "ingest"}, {"mcp"}, {"runtime"},
          {"coordinator"}, {"commands"}, {"agent"}, {"web"}, {"cli"}]
# utilities any layer may import; they import no magi package
LEAVES = {"addresses", "callstop", "clock", "fileio", "redaction", "yamlio", "throttle", "wrapperflags"}
RANK = {p: i for i, layer in enumerate(LAYERS) for p in layer}
ALLOWED = {
    # the settings resolver refuses a pod value that would reach the host with the one check every pod-creating path
    # applies (pods/hostsafe.py, which reads only engagement.models)
    ("magi.engagement.settings", "magi.pods.hostsafe"),
    # a pod is reached by its name, as every container is, over a client made on first use: through the one container
    # wrapper (exec/dockerapi.py)
    ("magi.pods.manager", "magi.exec.dockerapi"),
    ("magi.pods.gateway", "magi.exec.dockerapi"),
    # what a pod's gateway says, and whether a pod stands behind it, are read by the one reader of the gateway's files
    # (exec/gateway.py)
    ("magi.pods.manager", "magi.exec.gateway"),
    ("magi.pods.gateway", "magi.exec.gateway"),
    # what a side container is given is read by one reader, which the preflight and every placed line ask too (exec/side.py)
    ("magi.pods.manager", "magi.exec.side"),
    ("magi.pods.side", "magi.exec.side"),
    ("magi.pods.side", "magi.exec.dockerapi"),
    # a hub that cannot listen is the runtime's RunnerUnavailable: the session's infrastructure is missing
    ("magi.mcp.hub", "magi.runtime.base"),
    # which ledgers gate secrets is the target owner's (store.owner_gates_secrets), and what the content calls what a
    # ledger names (store.terms), each loaded through engagement.loader
    ("magi.state.store", "magi.engagement.loader"),
}


def _package(mod: str) -> str:
    return mod.split(".")[1] if mod.count(".") else ""


@cache
def edges() -> tuple[tuple[str, str], ...]:
    """Every (importing module, imported magi module) in src/magi, parsed once for both tests."""
    out = []
    for path in sorted(SRC.rglob("*.py")):
        mod = module_of(path)
        for node in ast.walk(ast.parse(path.read_text())):
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                out += [(mod, t) for t in targets(mod, path.name == "__init__.py", node) if t.startswith("magi.")]
    return tuple(out)


def test_no_package_imports_one_above_it():
    bad = []
    for src, dst in edges():
        a, b = _package(src), _package(dst)
        if a == b or b in LEAVES or not b:
            continue
        upward = a in LEAVES or b not in RANK or a not in RANK or RANK[b] >= RANK[a]
        if upward and (src, dst) not in ALLOWED:
            bad.append(f"{src} -> {dst}")
    assert not bad, "imports against the layering (docs/architecture/packages.md):\n" + "\n".join(sorted(set(bad)))


# an interpreter given a program's text on its line or by a here-document
TEXT = re.compile(r"\b(?:python3?|perl|ruby|node|php)\b(?:\s+-\S+)*\s+(?:-\w*[cer]\b|-?\s*<<)")


def test_content_holds_no_program_and_a_program_of_the_pod_imports_the_standard_library_alone():
    """The suite runs the pod's programs where `import magi` works; in the pod it does not."""
    assert not [p for p in CONTENT.rglob("*") if p.suffix in (".py", ".jq", ".sh")]
    assert not [f"{p.name}: {found[0]}" for p in load_pipelines().values() for s in p.steps if (found := TEXT.search(s.run))]
    for name, path in PROGRAMS.items():
        if path.suffix == ".py":
            nodes = [*ast.walk(ast.parse(path.read_text()))]
            got = {a.name for n in nodes if isinstance(n, ast.Import) for a in n.names} | {
                "." * n.level + (n.module or "") for n in nodes if isinstance(n, ast.ImportFrom)}
            assert {x.partition(".")[0] for x in got} <= sys.stdlib_module_names, name


def test_every_allowed_edge_still_exists():
    present = set(edges())
    assert {e for e in ALLOWED if e not in present} == set()


def test_close_out_imports_first_in_a_fresh_interpreter():
    """Imported before any other module of magi, `closeout` loads: no import cycle leads back to it."""
    r = subprocess.run([sys.executable, "-c", "import magi.coordinator.closeout as m; print(m.__file__)"],
                       env={**os.environ, "PYTHONPATH": str(SRC.parent)}, capture_output=True, text=True, timeout=120,
                       check=False)
    assert r.returncode == 0, r.stderr[-2000:]
    assert Path(r.stdout.strip()).resolve() == (SRC / "coordinator" / "closeout.py").resolve()
