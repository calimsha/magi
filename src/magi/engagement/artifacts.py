"""The files of the artifacts (ADR-0033): bulk tool output copied out of the pod and kept whole in the engagement
directory as `artifacts/<sha256>.<kind>.zst`. The hash is that of the uncompressed bytes. No deliverable names one.

A copy takes its name only once its source has ended without an error, so a transfer that fails or passes the cap leaves
no file. The cap counts the bytes that arrive: a size the pod reports decides nothing."""
from __future__ import annotations

import hashlib
import re
from collections.abc import Iterable, Iterator
from compression import zstd
from dataclasses import dataclass
from pathlib import Path

from magi.fileio import private_dir, staged

from .layout import ARTIFACTS_DIR

CAP = 256 << 20            # the bytes of an artifact copied out of the pod; one over it is neither copied nor selected
LINE_MAX = 64 << 10        # the bytes of a line `Artifact.lines` returns; a longer one is skipped
HEAD_BYTES = 8192          # what `Artifact.head` returns by default
CHUNK = 1 << 20            # the bytes `Artifact.chunks` reads at a time
_KIND = re.compile(r"[a-z][a-z0-9-]{1,40}")
_HASH = re.compile(r"[0-9a-f]{64}")
CompressionError = zstd.ZstdError


class TooLarge(Exception):
    """The source passed `CAP` bytes: `seen` of them had arrived when the copy stopped."""

    def __init__(self, seen: int):
        super().__init__(f"{seen} bytes arrived and the cap is {CAP}")
        self.seen = seen


@dataclass(frozen=True)
class Stored:
    hash: str
    size: int            # the bytes of the artifact, uncompressed
    path: Path


def directory(eng_dir: Path) -> Path:
    """The artifacts directory of the engagement `eng_dir` (not made)."""
    return Path(eng_dir) / ARTIFACTS_DIR


def purged(eng_dir: Path) -> bool:
    """Whether a purge of the evidence removed the artifacts. Ask it only where the ledger holds one: keeping an
    artifact makes the directory, and a file missing from a directory that is there is a fault."""
    return not directory(eng_dir).exists()


def path_of(eng_dir: Path, digest: str, kind: str) -> Path:
    """The file an artifact is kept in. ValueError for a malformed hash or kind, so that no name leaves the
    directory."""
    if not _HASH.fullmatch(digest) or not _KIND.fullmatch(kind):
        raise ValueError("an artifact is named by a sha256 and a lower-case kind")
    return directory(eng_dir) / f"{digest}.{kind}.zst"


def copy_in(eng_dir: Path, kind: str, chunks: Iterable[bytes], *, cap: int | None = None) -> Stored:
    """Keep the bytes of `chunks` as an artifact; the same content twice is one file. `TooLarge` when more than `cap`
    bytes arrive (None: `CAP`)."""
    cap = CAP if cap is None else cap
    if not _KIND.fullmatch(kind):
        raise ValueError(f"{kind!r} is no artifact kind")
    d = private_dir(directory(eng_dir))
    sha, size = hashlib.sha256(), 0
    with staged(d, ".incoming.", ".tmp", fsync=True) as out:
        with zstd.ZstdFile(out.file, "wb") as frame:
            for chunk in chunks:
                size += len(chunk)
                if size > cap:
                    raise TooLarge(size)
                sha.update(chunk)
                frame.write(chunk)
        final = d / f"{sha.hexdigest()}.{kind}.zst"
        if not final.exists():
            out.target = final
    return Stored(sha.hexdigest(), size, final)


class Artifact:
    """A stored artifact, read back. `pod_path` is the pod file it was copied from, None when the caller does not know
    it: a kind with one file per host (`spider-plus-json`) reads the host from that name."""

    def __init__(self, path: Path, pod_path: str | None = None):
        self.path = path
        self.pod_path = pod_path

    def head(self, n: int = HEAD_BYTES) -> bytes:
        """Its first `n` bytes."""
        with zstd.ZstdFile(self.path, "rb") as f:
            return f.read(n)

    def read(self) -> bytes:
        """The whole of it, in memory: for a kind that reads its file as one document."""
        with zstd.ZstdFile(self.path, "rb") as f:
            return f.read()

    def chunks(self) -> Iterator[bytes]:
        """Its bytes in order, `CHUNK` at a time: for a kind that reads its file as a stream."""
        with zstd.ZstdFile(self.path, "rb") as f:
            while chunk := f.read(CHUNK):
                yield chunk

    def opens(self, other: Artifact) -> bool:
        """Whether its bytes are those `other` begins with."""
        with zstd.ZstdFile(other.path, "rb") as f:
            return all(f.read(len(chunk)) == chunk for chunk in self.chunks())

    def lines(self) -> Iterator[tuple[int, str]]:
        """Each line as (its number from 1, its text without the line end, decoded leniently); a line longer than
        `LINE_MAX` bytes is skipped (its number is still counted)."""
        with zstd.ZstdFile(self.path, "rb") as f:
            n = 0
            while raw := f.readline(LINE_MAX + 1):
                n += 1
                if len(raw) > LINE_MAX and not raw.endswith(b"\n"):
                    while (rest := f.readline(LINE_MAX)) and not rest.endswith(b"\n"):
                        pass
                    continue
                yield n, raw.rstrip(b"\r\n").decode("utf-8", "replace")

    def columns(self) -> list[str]:
        """The fields of its first line, the names of its columns when it is a tab-separated table."""
        return next(self.lines(), (1, ""))[1].split("\t")

    def rows(self) -> Iterator[tuple[int, dict[str, str]]]:
        """Each line under the first of a tab-separated table, as (its number, its fields by the column the first line
        names); ValueError for a line of more or fewer fields than there are columns."""
        lines = self.lines()
        names = next(lines, (1, ""))[1].split("\t")
        for n, line in lines:
            fields = line.split("\t")
            if len(fields) != len(names):
                raise ValueError(f"line {n} has {len(fields)} field(s) and the first line names {len(names)} column(s)")
            yield n, dict(zip(names, fields, strict=True))


def open_artifact(eng_dir: Path, digest: str, kind: str, pod_path: str | None = None) -> Artifact | None:
    """The artifact as the engagement keeps it, None when its file is not there."""
    path = path_of(eng_dir, digest, kind)
    return Artifact(path, pod_path) if path.is_file() else None
