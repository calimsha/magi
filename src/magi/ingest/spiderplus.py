"""The `spider-plus-json` artifact kind (ADR-0033): what NetExec's module `spider_plus` writes of one host, every
readable file of every share it could list. The host is told by the name of the file alone, `<host>.json`:

    { "<share>": { "<path>": {"size": "1.50 KB", "ctime_epoch": "…", "mtime_epoch": "…", "atime_epoch": "…"} } }

Of a host in scope the ledger keeps the files with at least one of `_REASONS`, a fact for each share and a count of
the rest. The module tells nothing of what the identity could write, so no access to a share is recorded here. On a
secret-gated engagement a file whose `<share>/<path>` the detector flags is dropped and counted, never its host."""
from __future__ import annotations

import heapq
import posixpath
import re

from magi.addresses import host_matches
from magi.engagement.artifacts import Artifact
from magi.redaction import looks_like_secret
from magi.state import facts as FT
from magi.state import models as M

from . import web as W
from .artifacts import Context, Entry, Kind, Page, Query, QueryError, Selection, matcher
from .directory import json_doc

RULES_VERSION = 1               # a change of what `select` returns bumps it
HOST_CAP = 100                  # the selected files one host keeps
SNIFF_EPOCHS = 2                # the different *_epoch keys a sniffed head shows, at least
METHOD = "spider_plus"
SUFFIX = ".json"
_SAFE = W.VALUE_SAFE.replace("=", "")     # what a file's name keeps as it is in a fact's what

# best first: a host over its cap lets go of the worst. A fact lists them in this order, and `content/rank.yaml` relies
# on it
_REASONS = ("gpp-xml", "unattend", "key-material", "keepass", "config", "logon-script", "backup-image",
            "git-credentials", "ovpn", "rdp", "vnc", "credential-name")
_GPP = frozenset({"groups.xml", "services.xml", "scheduledtasks.xml", "datasources.xml", "drives.xml",
                  "printers.xml"})
_UNATTEND = frozenset({"unattend.xml", "sysprep.inf"})
_SCRIPT_SHARES = frozenset({"netlogon", "sysvol"})
_SCRIPT_EXTS = frozenset({".ps1", ".bat", ".cmd", ".vbs"})
_BACKUP_EXTS = frozenset({".bak", ".sql", ".dump", ".vmdk", ".vhd", ".vhdx"})
_BACKUP_NAMES = frozenset({"ntds.dit", "sam", "system"})
_KEY_EXTS = frozenset({".pfx", ".p12", ".pem", ".ppk"})
_CRED_WORDS = ("pass", "pwd", "cred", "secret", "mdp", "motdepasse", "login")
_EPOCHS = ("ctime_epoch", "mtime_epoch", "atime_epoch")
_UNITS = {"B": 0, "KB": 1, "MB": 2, "GB": 3, "TB": 4, "PB": 5, "EB": 6, "ZB": 7, "YB": 8}
_NESTED = re.compile(r'\{\s*"[^"\n]{1,256}"\s*:\s*\{\s*"[^"\n]{1,4096}"\s*:\s*\{')


def sniff(head: bytes) -> bool:
    text = head.decode("utf-8", "replace").lstrip("\ufeff \t\r\n")
    if not text.startswith("{") or not _NESTED.search(text) or '"size"' not in text:
        return False
    return sum(f'"{k}"' in text for k in _EPOCHS) >= SNIFF_EPOCHS


class _File:
    """One selected file, sorted by the rank of its best reason and then by share and path."""
    __slots__ = ("key", "path", "reasons", "share", "size")

    def __init__(self, share: str, path: str, reasons: tuple[str, ...], size: object):
        self.share, self.path, self.reasons, self.size = share, path, reasons, size
        self.key = (_REASONS.index(reasons[0]), share, path)

    def __lt__(self, other: _File) -> bool:      # heapq is a min-heap: the worst file is the smallest, so it is popped
        return self.key > other.key


class _Share:
    """What the artifact holds of one share: its files, their total bytes and the newest modification."""
    __slots__ = ("files", "name", "newest", "total")

    def __init__(self, name: str) -> None:
        self.name, self.files, self.total, self.newest = name, 0, 0, ""


def _host_of(artifact: Artifact) -> str | None:
    """The host that the artifact's file in the pod is named for, None when its name is no host."""
    raw = posixpath.basename((artifact.pod_path or "").strip())
    if raw.lower().endswith(SUFFIX):
        raw = raw[: -len(SUFFIX)]
    try:
        return W.map_host(raw)
    except ValueError:
        return None


def _doc(artifact: Artifact) -> dict[str, dict[str, dict]]:
    """The artifact's `{share: {path: meta}}`, held in memory whole. A share or a file that is no object is left out."""
    doc = json_doc(artifact.read().decode("utf-8", "replace"), "spider-plus-json document")
    if not isinstance(doc, dict):
        raise ValueError("not a spider-plus-json document: its top level is not an object")  # noqa: TRY004 - a malformed file is the ingest contract's ValueError
    out: dict[str, dict[str, dict]] = {}
    for share, files in doc.items():
        if isinstance(share, str) and isinstance(files, dict):
            clean = {p: m for p, m in files.items() if isinstance(p, str) and isinstance(m, dict)}
            if clean:
                out[share] = clean
    return out


def _bytes(size: object) -> int | None:
    """The bytes of a size as the module writes it (`512 B`, `1.50 KB`), None for anything else."""
    if not isinstance(size, str):
        return None
    num, _, unit = size.strip().rpartition(" ")
    if unit.upper() not in _UNITS:
        return None
    try:
        return int(float(num) * 1024 ** _UNITS[unit.upper()])
    except ValueError:
        return None


def _reasons(share: str, path: str) -> tuple[str, ...]:
    name = posixpath.basename(path).lower()
    ext = posixpath.splitext(name)[1]
    low = share.lower()
    found = {
        "gpp-xml": low == "sysvol" and name in _GPP,
        "unattend": name in _UNATTEND,
        "key-material": ext in _KEY_EXTS or name.startswith("id_rsa"),
        "keepass": ext == ".kdbx",
        "config": ext == ".config" or (name.startswith("appsettings") and ext == ".json"),
        "logon-script": low in _SCRIPT_SHARES and ext in _SCRIPT_EXTS,
        "backup-image": ext in _BACKUP_EXTS or name in _BACKUP_NAMES,
        "git-credentials": name == ".git-credentials",
        "ovpn": ext == ".ovpn",
        "rdp": ext == ".rdp",
        "vnc": ext == ".vnc",
        "credential-name": any(w in name for w in _CRED_WORDS),
    }
    return tuple(r for r in _REASONS if found[r])


def select(artifact: Artifact, ctx: Context) -> Selection:
    out = Selection()
    doc = _doc(artifact)
    out.count = sum(len(files) for files in doc.values())
    host = _host_of(artifact)
    if host is None:
        out.dropped.append(("no host in the pod file name", posixpath.basename(artifact.pod_path or ""), out.count))
        return out
    if not ctx.in_scope(host):
        out.dropped.append(("out-of-scope host", host, out.count))
        return out
    out.covers = [ctx.cover_of(host)][:M.ARTIFACT_COVERS_MAX]
    kept: list[_File] = []
    shares: dict[str, _Share] = {}
    dropped = {"secret-looking path": 0, "path over the pointer cap": 0}
    for share in sorted(doc):
        s = shares[share] = _Share(share)
        for path in sorted(doc[share]):
            meta = doc[share][path]
            s.files += 1
            if (n := _bytes(meta.get("size"))) is not None:
                s.total += n
            # despite its name a time is a text, `YYYY-MM-DD HH:MM:SS`, which sorts as the times do
            if isinstance(mtime := meta.get("mtime_epoch"), str) and mtime > s.newest:
                s.newest = mtime
            if not (reasons := _reasons(share, path)):
                continue
            at = f"{share}/{path}"
            if ctx.gated and looks_like_secret(at) is not None:
                dropped["secret-looking path"] += 1
                continue
            if len(at) > M.POINTER_AT_MAX:
                dropped["path over the pointer cap"] += 1
                continue
            heapq.heappush(kept, _File(share, path, reasons, meta.get("size")))
            if len(kept) > HOST_CAP:
                heapq.heappop(kept)
    out.events = [_host_event(ctx, host, kept, shares, out.count)]
    for why, n in dropped.items():
        if n:
            out.dropped.append((why, host, n))
    return out


def _host_event(ctx: Context, host: str, kept: list[_File], shares: dict[str, _Share], count: int) -> dict:
    facts: list[str | M.FactSpec] = [M.FactSpec(what=_named(f), value=_value(f), method=METHOD,
                                          pointer=M.ArtifactPointer(artifact=ctx.artifact, at=f"{f.share}/{f.path}"))
                               for f in sorted(kept, key=lambda f: f.key)]
    facts += [M.FactSpec(what=FT.key(f"spider share {W.what_text(s.name, _SAFE)}"),
                         value=f"{s.files} file(s), {s.total} bytes, newest {W.value_text(s.newest) or 'unknown'}",
                         method=METHOD,
                         pointer=M.ArtifactPointer(artifact=ctx.artifact, at=f"share {s.name}"))
              for s in (shares[k] for k in sorted(shares))]
    facts.append(M.FactSpec(what=FT.key("spider files"),
                            value=f"{count} file(s) on {len(shares)} share(s), {len(kept)} selected, "
                                  f"{count - len(kept)} not kept", method=METHOD,
                            pointer=M.ArtifactPointer(artifact=ctx.artifact, at=f"host {host}")))
    return M.MapUpsertHost(host=host, facts=facts, source=ctx.source, confidence="low").model_dump(
        exclude={"actor"}, exclude_none=True)


def _named(f: _File) -> str:
    return W.what_text(f"{f.share}/{f.path}", _SAFE)


def _value(f: _File) -> str:
    shown = W.value_text(f.size) if isinstance(f.size, str) and f.size else "size unknown"
    return f"{', '.join(f.reasons)} ({shown})"


def _line(share: str, path: str, meta: dict) -> str:
    """The line that a query matches and shows."""
    size = meta.get("size") if isinstance(meta.get("size"), str) else "?"
    mtime = meta.get("mtime_epoch") if isinstance(meta.get("mtime_epoch"), str) else "?"
    return f"{share}/{path} | {size} | {mtime}"


def query(artifact: Artifact, q: Query) -> Page:
    host = _host_of(artifact)
    if host is None:
        raise QueryError("the artifact's pod file name names no host, so no entry can be scope-checked")
    if q.host is not None and not host_matches(host, q.host):
        return Page([], False, 0, 0)
    match = matcher(q.text, regex=q.regex)
    allowed = q.allowed(host)
    entries: list[Entry] = []
    matched = withheld = 0
    for share, files in _doc(artifact).items():
        for path, meta in files.items():
            line = _line(share, path, meta)
            if not match(line):
                continue
            if not allowed:
                withheld += 1
                continue
            matched += 1
            if matched <= q.offset:
                continue
            if len(entries) == q.limit:
                return Page(entries, True, withheld, matched)
            entries.append(Entry(host, f"{share}/{path}", line))
    return Page(entries, False, withheld, matched)


KIND = Kind("spider-plus-json", RULES_VERSION,
            "NetExec spider_plus per-host JSON (share -> path -> size and times): kept whole, the credential-class "
            "and high-value files selected into the ledger",
            sniff, select, query)
