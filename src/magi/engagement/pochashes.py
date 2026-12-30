"""The sha256 of every file a cve session fetched into `loot/pocs/<CVE-id>/`, kept in the engagement directory as
`poc-hashes/<CVE-id>.sha256` in sha256sum format. Only the hub process writes it, when it fetches or unpacks a file. The
copy of the sums in the pod decides nothing: a worker can rewrite anything inside the pod, never this file."""
from __future__ import annotations

import posixpath
import re
from pathlib import Path

from magi.fileio import private_dir, write_private

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)
_LINE = re.compile(r"([0-9a-f]{64})  (.+)")
HASH_DIR = "poc-hashes"


def normal_cve(text: str) -> str | None:
    """`text` as an upper-case CVE id, None when it is not exactly one."""
    return text.upper() if CVE_RE.fullmatch(text) else None


def hash_file(eng_dir: Path, cve_id: str) -> Path:
    return Path(eng_dir) / HASH_DIR / f"{cve_id}.sha256"


def relative(path: str) -> str | None:
    """`path` normalised, None unless it is one line that names something below the directory it is relative to."""
    p = posixpath.normpath(path)
    if p in (".", "") or p.startswith(("/", "../")) or p == ".." or "\n" in p or "\r" in p:
        return None
    return p


def poc_hashes(eng_dir: Path, cve_id: str) -> dict[str, str]:
    """Path relative to `loot/pocs/<CVE-id>/` -> the sha256 the harness recorded; {} for none or an id that is no
    CVE's."""
    if (cve := normal_cve(cve_id)) is None:
        return {}
    try:
        text = hash_file(eng_dir, cve).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return {}
    found: dict[str, str] = {}
    for line in text.splitlines():
        if (m := _LINE.fullmatch(line)) and (rel := relative(m.group(2))) is not None:
            found[rel] = m.group(1)
    return found


def record_hashes(eng_dir: Path, cve_id: str, new: dict[str, str]) -> None:
    """Add or replace `new` (relative path -> sha256 hex) in the CVE's hash file."""
    cve = normal_cve(cve_id)
    if cve is None:
        raise ValueError(f"{cve_id!r} is not a CVE id")
    cur = poc_hashes(eng_dir, cve)
    for path, digest in new.items():
        if (rel := relative(path)) is None or not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise ValueError(f"cannot record {path!r}")
        cur[rel] = digest
    private_dir(Path(eng_dir) / HASH_DIR)
    write_private(hash_file(eng_dir, cve), "".join(f"{d}  {p}\n" for p, d in sorted(cur.items())))
