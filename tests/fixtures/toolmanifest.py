"""The operator's tool manifest read against its provisioning script. The bump tests work on a copy of both as they once
stood (`fixtures/toolpins/`), so a pin the operator moves changes no bump test. See `docs/provisioning.md`."""
import re
import shutil
import subprocess
from pathlib import Path

from magi.pods import provisioning as PV
from magi.pods.pins import bump as PB
from magi.pods.pins import script as PS

TOOL_FILES = PB.FILES
FROZEN = Path(__file__).parent / "toolpins"     # both files, the pins at grpcurl 1.9.4, garak 0.17.0, skillspector 2.12.0


def tool_tree(root: Path) -> Path:
    """`root` holding a copy of the frozen provisioning script (its mode kept) and tool manifest."""
    for rel in (PV.PROVISION_SCRIPT, PV.MANIFEST):
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(FROZEN / rel, root / rel)
    return root


def script_registry(script: Path) -> dict[str, tuple[str, str]]:
    """id -> (pin as `--list` prints it, probe path) of the provisioning script `script`, in registry order."""
    out = subprocess.run(["bash", str(script), "--list"], capture_output=True, text=True, check=True, timeout=60)
    lines = out.stdout.splitlines()[1:]
    pins = {ln.split(" ", 1)[0]: ln.split(" ", 1)[1].strip() for ln in lines[::2]}
    probes = dict(re.findall(r"^reg (\S+)\s+(\S+)", script.read_text(), re.MULTILINE))
    assert list(pins) == list(probes)
    return {t: (pins[t], probes[t]) for t in pins}


def assert_agrees(root: Path) -> None:
    """The manifest and the script under `root` name the same tools, pins, probes and hosts. An entry has a digest
    exactly when its installer checks one."""
    script = root / PV.PROVISION_SCRIPT
    assert subprocess.run(["bash", "-n", str(script)], timeout=30, check=False).returncode == 0
    m = PV.manifest(root / PV.MANIFEST)
    reg = script_registry(script)
    assert set(m) == set(reg)
    assert {t: s.version for t, s in m.items()} == {t: pin for t, (pin, _) in reg.items()}
    assert {t: s.probe or "-" for t, s in m.items()} == {t: probe for t, (_, probe) in reg.items()}
    fn_of = {t.replace("-", "_"): t for t in m}
    bodies = PS.installers(script.read_text())
    assert set(bodies) == set(fn_of)
    assert {t for t, s in m.items() if s.sha256} == {fn_of[fn] for fn, body in bodies.items() if "$sha" in body}
    assert {t: s.provenance for t, s in m.items() if s.provenance and PS.provenance(s.provenance) is None} == {}
    wrong = {fn_of[fn]: sorted(set(re.findall(r"https://([A-Za-z0-9.-]+)", body)) - set(m[fn_of[fn]].hosts))
             for fn, body in bodies.items()}
    assert {t: hosts for t, hosts in wrong.items() if hosts} == {}
