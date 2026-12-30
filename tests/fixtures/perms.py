"""Permission bits as a test asserts and sets them, and a directory's files compared before and after."""
import hashlib
import shutil
import stat
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path


def mode_of(path) -> int:
    """The permission bits of `path` (`0o600`)."""
    return Path(path).stat().st_mode & 0o777


def tree_digests(d, *, skip: tuple[str, ...] = ()) -> dict[str, str]:
    """{path below `d`: sha256} of every file under `d` whose name does not end with one of `skip`."""
    return {str(p.relative_to(d)): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(Path(d).rglob("*")) if p.is_file() and not p.name.endswith(skip)}


def _write_bits(root: Path, *, on: bool) -> None:
    for p in [root, *root.rglob("*")]:
        mode = p.stat().st_mode
        p.chmod(mode | stat.S_IWUSR if on else mode & ~(stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH))


@contextmanager
def read_only_copy(d: Path, name: str = "ro") -> Iterator[Path]:
    """A copy of `d` named `name` beside it, with every write bit off for the block; the owner's comes back after it,
    so the copy can be removed."""
    ro = d.parent / name
    shutil.copytree(d, ro)
    _write_bits(ro, on=False)
    try:
        yield ro
    finally:
        _write_bits(ro, on=True)
