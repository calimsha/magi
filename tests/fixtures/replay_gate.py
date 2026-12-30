"""The scripts of the replay gate (`scripts/replay`) as modules of the test process. That directory is no package, so
`load` reads a script from its file under a name of its own, and the directory goes on sys.path, as it is for a script
run there, so that the scripts' imports of each other resolve."""
import importlib.util
import sys

from fixtures.frozen import REPO

DIR = REPO / "scripts" / "replay"
if str(DIR) not in sys.path:
    sys.path.insert(0, str(DIR))


def load(name: str):
    spec = importlib.util.spec_from_file_location(f"replay_gate_{name}", DIR / f"{name}.py")
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod
