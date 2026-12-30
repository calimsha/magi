"""The package source as the tests that hold a rule from it read it: module names, and what an import statement names,
a relative one resolved against the module that holds it."""
import ast
from pathlib import Path

from fixtures.content import SRC


def module_of(path: Path) -> str:
    """The dotted name of the module in source file `path`; a package's for its `__init__.py`."""
    parts = list(path.relative_to(SRC.parent).with_suffix("").parts)
    return ".".join(parts[:-1] if parts[-1] == "__init__" else parts)


def base_of(mod: str, is_pkg: bool, node: ast.ImportFrom) -> str:
    """The module that `node` imports from, in module `mod` (`is_pkg`: `mod` is a package's `__init__`)."""
    if not node.level:
        return node.module or ""
    parts = mod.split(".") if is_pkg else mod.split(".")[:-1]
    parts = parts[: len(parts) - node.level + 1]
    return ".".join(parts + ([node.module] if node.module else []))


def targets(mod: str, is_pkg: bool, node: ast.Import | ast.ImportFrom) -> list[str]:
    """The modules an import statement names. `from . import x` and `from magi import x` name `x`, any other the
    module its names come from."""
    if isinstance(node, ast.Import):
        return [a.name for a in node.names]
    base = base_of(mod, is_pkg, node)
    if node.module is None or base == "magi":
        return [f"{base}.{a.name}" for a in node.names]
    return [base]
