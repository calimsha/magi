"""The scope reader's questions asked with a text: each walks it and asks its product, as the checks ask the product of
the lines they read."""
from collections.abc import Callable

from magi.exec.extract import files, walk
from magi.exec.extract.shell import Enters
from magi.exec.extract.trace import Env


def run_files(command: str, *, at: str = "", enters: Enters | None = None) -> list[tuple[str, str]]:
    return pairs(files.run_files(walk.walk(command), at=at, enters=enters))


def pairs(found: files.Ways) -> list[tuple[str, str]]:
    """(path, how) of each way `files.run_files` found."""
    return [(path, how) for path, hows in found.items() for how in hows]


def copied_sources(command: str, *, at: str = "", enters: Enters | None = None) -> list[str] | None:
    return files.copied_sources(walk.walk(command), at=at, enters=enters)


def script_envs(command: str, env: Env, enters: Enters | None = None) -> dict[str, Env]:
    return files.script_envs(walk.walk(command), env, enters)


def config_writes(command: str, env: Env | None = None, at: str | Callable[[], str] = "") -> list[str]:
    return files.config_writes(walk.walk(command), env, at)


def written_paths(command: str) -> list[str] | None:
    return files.written_paths(walk.walk(command))
