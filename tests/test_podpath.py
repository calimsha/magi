"""`mcp/podpath.py::UNDER`: whether a path, resolved by the shell that runs it, lies under a root."""
from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from magi.mcp.podpath import UNDER


def _ask(function: str, root: str, path: str, *mode: str, cwd: str | None = None) -> tuple[int, str]:
    """(status, `$r`) of `function ROOT PATH [-m]` in a fresh `sh` standing in `cwd`, as a pod-side check runs it."""
    done = subprocess.run(["sh", "-c", UNDER + f'{function} "$@"; printf "%s %s" $? "$r"', "sh", root, path, *mode],
                          capture_output=True, text=True, check=True, cwd=cwd)
    status, _, resolved = done.stdout.partition(" ")
    return int(status), resolved


@pytest.fixture
def tree(tmp_path: Path) -> Path:
    """A root with a file, a sibling whose name opens with the root's, a directory outside, and links out and in."""
    base = tmp_path.resolve()
    for file in ("root/in/file", "root-evil/file", "outside/file"):
        (base / file).parent.mkdir(parents=True)
        (base / file).write_text("x")
    (base / "root/out").symlink_to(base / "outside")
    (base / "root/back").symlink_to(base / "root/out/../root/in")
    (base / "root/loop").symlink_to(base / "root/loop")
    return base


def test_a_path_is_under_a_root_only_when_it_resolves_below_it(tree: Path) -> None:
    root = str(tree / "root")
    inside = str(tree / "root/in/file")
    assert _ask("under", root, inside) == (0, inside)
    assert _ask("under", root, f"{root}/back/file") == (0, inside)          # a link out and back in is its file
    assert _ask("under", root, f"{root}/in/absent") == (0, f"{root}/in/absent")
    for left in ("root-evil/file", "outside/file", "root/out/file", "root/../outside/file", "root/in/../../root-evil"):
        status, resolved = _ask("under", root, str(tree / left))
        assert (status, resolved.startswith(root + "/")) == (1, False), left
    assert _ask("under", root, root) == (1, root)
    assert _ask("at_or_under", root, root) == (0, root)
    assert _ask("at_or_under", root, str(tree / "root-evil"))[0] == 1
    assert _ask("at_or_under", root, f"{root}/in/..") == (0, root)


def test_a_path_that_does_not_resolve_is_under_no_root(tree: Path) -> None:
    root = str(tree / "root")
    for path in (f"{root}/absent/deeper/file", f"{root}/loop", ""):
        assert _ask("under", root, path) == (2, ""), path
        assert _ask("at_or_under", root, path)[0] == 1, path
    assert _ask("under", root, f"{root}/absent/deeper/file", "-m") == (0, f"{root}/absent/deeper/file")
    assert _ask("under", root, str(tree / "absent/../outside/file"), "-m") == (1, str(tree / "outside/file"))


def test_a_name_that_opens_with_a_dash_or_holds_blanks_is_a_path(tree: Path) -> None:
    root = str(tree / "root")
    for name in ("-m", "--help", "a b", "*"):
        (tree / "root" / name).write_text("x")
        assert _ask("under", root, f"{root}/{name}") == (0, f"{root}/{name}"), name
        assert _ask("under", root, name, cwd=root) == (0, f"{root}/{name}"), name
    assert _ask("under", "/", "/etc")[0] == 1                                # the root `/` holds nothing
    assert _ask("under", "", "/etc") == (0, "/etc")                          # and the empty root every absolute path,
    assert _ask("at_or_under", "", f"{root}/absent/deeper/file")[0] == 1     # but no path that does not resolve
