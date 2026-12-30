"""What the server remembers of sign-ins: the sessions, the browsers that signed in before, and the file that keeps both
over a restart. The server issues every id at random and stores only its sha256."""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import math
import os
import secrets
import threading
import time
from collections.abc import Callable
from contextlib import suppress
from pathlib import Path
from typing import Any, ClassVar, Protocol

from magi.fileio import write_atomic

log = logging.getLogger("magi.web")

# in the engagements root; private, since its HMAC of the token allows an offline guess at MAGI_WEB_TOKEN
SESSION_FILE = ".web-sessions.json"


def id_digest(secret: str) -> str:
    """The sha256 (hex) an id is remembered by: the id itself is never stored."""
    return hashlib.sha256(secret.encode()).hexdigest()


class SectionStore(Protocol):
    """Where id digests are kept: a named section of `{digest: [numbers]}` for each kind of id."""

    def load(self, section: str) -> dict[str, list[float]]: ...

    def write(self, section: str, data: dict[str, list[float]]) -> None: ...


class _Persisted:
    """Ids with the wall-clock times that expire them. `_lock` is held around every use of `_entries` once the object is
    built."""

    SECTION: ClassVar[str]                                       # store section: {sha256(id): [numbers]}
    LIMITS: ClassVar[tuple[str, ...]]    # number i of an entry expires it after the seconds in the attribute LIMITS[i]

    def __init__(self, clock: Callable[[], float], store: SectionStore | None):
        self.clock, self.store = clock, store
        self._entries: dict[str, tuple[float, ...]] = {}         # sha256(id) -> its numbers
        self._saved: dict[str, tuple[float, ...]] = {}           # the entries as last written
        self._lock = threading.Lock()
        if store is not None:
            self._entries = {k: tuple(v) for k, v in store.load(self.SECTION).items()}
            if self._sweep(self.clock()):
                self._persist()
        self._saved = dict(self._entries)

    def _expired(self, now: float, entry: tuple[float, ...]) -> bool:
        return any(now - at >= getattr(self, limit) for at, limit in zip(entry, self.LIMITS, strict=True))

    def _sweep(self, now: float) -> bool:
        """Delete every expired entry; whether any was."""
        gone = [k for k, v in self._entries.items() if self._expired(now, v)]
        for k in gone:
            del self._entries[k]
        return bool(gone)

    def _persist(self) -> None:
        self._saved = dict(self._entries)
        if self.store is not None:
            self.store.write(self.SECTION, {k: list(v) for k, v in self._entries.items()})


class KnownDevices(_Persisted):
    """Browsers that signed in, each by a random id in its device cookie. Their failed sign-ins are counted by that id,
    so a lock another client at the same address earns never reaches the operator's browser."""

    SECTION = "devices"                                  # {sha256(id): [issued at]}
    LIMITS = ("ttl",)

    def __init__(self, *, ttl: float = 30 * 86400, max_ids: int = 256, clock: Callable[[], float] = time.time,
                 store: SectionStore | None = None):
        self.ttl, self.max_ids = ttl, max_ids
        super().__init__(clock, store)

    def issue(self, replaces: str = "") -> str:
        """A new id for a browser that just signed in; the one it presented (`replaces`) is forgotten."""
        dev = secrets.token_urlsafe(32)
        with self._lock:
            now = self.clock()
            if replaces:
                self._entries.pop(id_digest(replaces), None)
            self._sweep(now)
            while len(self._entries) >= self.max_ids:          # still full: forget the oldest browser
                del self._entries[min(self._entries, key=self._entries.__getitem__)]
            self._entries[id_digest(dev)] = (now,)
            self._persist()
        return dev

    def known(self, dev: str) -> bool:
        if not dev:
            return False
        key = id_digest(dev)
        with self._lock:
            entry = self._entries.get(key)
            if entry is None:
                return False
            if not self._expired(self.clock(), entry):
                return True
            del self._entries[key]
            self._persist()
            return False


class Sessions(_Persisted):
    """Sign-in sessions. One ends `ttl` seconds after its sign-in, `idle` seconds after its last use, or at sign-out, so
    a copied cookie dies with it."""

    SECTION = "sessions"                                         # {sha256(id): [created, last used]}
    LIMITS = ("ttl", "idle")
    TOUCH_EVERY = 60.0      # seconds a last use may stay unwritten: a restart can only shorten the idle time left

    def __init__(self, *, ttl: float = 12 * 3600, idle: float = 2 * 3600, clock: Callable[[], float] = time.time,
                 store: SectionStore | None = None):
        self.ttl, self.idle = ttl, idle
        super().__init__(clock, store)

    def new(self) -> str:
        sid = secrets.token_urlsafe(32)
        with self._lock:
            now = self.clock()
            self._sweep(now)
            self._entries[id_digest(sid)] = (now, now)
            self._persist()
        return sid

    def check(self, sid: str) -> bool:
        """True for a live session (and marks it used); an expired one is deleted."""
        if not sid:
            return False
        key = id_digest(sid)
        with self._lock:
            hit = self._entries.get(key)
            if hit is None:
                return False
            now = self.clock()
            if self._expired(now, hit):
                del self._entries[key]
                self._persist()
                return False
            self._entries[key] = (hit[0], now)
            if now - self._saved[key][1] >= self.TOUCH_EVERY:
                self._persist()
            return True

    def drop(self, sid: str) -> None:
        if not sid:
            return
        with self._lock:
            if self._entries.pop(id_digest(sid), None) is not None:
                self._persist()


class SessionFile:
    """The sections in a file of mode 0600. One written under another token, or not readable, is dropped whole at the
    start. A write that fails removes the file, so a restart does not revive a session that ended."""

    SECTIONS: ClassVar[dict[str, int]] = {c.SECTION: len(c.LIMITS) for c in (Sessions, KnownDevices)}   # section -> numbers per entry
    _LABEL = b"magi-web-sessions"

    def __init__(self, path: Path, token: str):
        self.path = path
        self._fp = hmac.new(token.encode(), self._LABEL, hashlib.sha256).hexdigest()
        self._lock = threading.Lock()
        self._doc = self._read()

    def load(self, section: str) -> dict[str, list[float]]:
        with self._lock:
            return {k: list(v) for k, v in self._doc[section].items()}

    def write(self, section: str, data: dict[str, list[float]]) -> None:
        with self._lock:
            self._doc[section] = data
            self._flush(self._doc)

    def _read(self) -> dict[str, dict[str, list[float]]]:
        empty: dict[str, dict[str, list[float]]] = {s: {} for s in self.SECTIONS}
        try:
            fd = os.open(self.path, os.O_RDONLY | os.O_NOFOLLOW)
        except FileNotFoundError:
            return empty
        except OSError as e:
            return self._drop(empty, f"is unreadable ({e.strerror})")
        try:
            with os.fdopen(fd, "rb") as f:
                doc = json.loads(f.read())
        except (OSError, ValueError):
            return self._drop(empty, "is unreadable or corrupt")
        if not isinstance(doc, dict) or not isinstance(doc.get("token_hmac"), str):
            return self._drop(empty, "is corrupt")
        if not hmac.compare_digest(doc["token_hmac"], self._fp):
            return self._drop(empty, "was written under another MAGI_WEB_TOKEN")
        out: dict[str, dict[str, list[float]]] = {}
        for section, arity in self.SECTIONS.items():
            entries = doc.get(section, {})
            if not isinstance(entries, dict) or not all(_entry(k, v, arity) for k, v in entries.items()):
                return self._drop(empty, "is corrupt")
            out[section] = {k: [float(x) for x in v] for k, v in entries.items()}
        return out

    def _drop(self, empty: dict[str, dict[str, list[float]]], why: str) -> dict[str, dict[str, list[float]]]:
        log.warning("web sessions file %s %s: every session and known browser dropped", self.path, why)
        self._flush(empty)
        return empty

    def _flush(self, doc: dict[str, dict[str, list[float]]]) -> None:
        body = json.dumps({"token_hmac": self._fp, **doc}, separators=(",", ":"))
        try:
            write_atomic(self.path, body, fsync=True)
        except OSError as e:
            log.error("web sessions file %s not written (%s): removed, a restart signs everyone out", self.path, e)
            with suppress(OSError):
                self.path.unlink()


def _entry(key: Any, value: Any, arity: int) -> bool:
    """Whether an entry of the file is a sha256 in hex with `arity` finite numbers."""
    return (isinstance(key, str) and len(key) == 64 and all(c in "0123456789abcdef" for c in key)
            and isinstance(value, list) and len(value) == arity
            and all(isinstance(x, int | float) and not isinstance(x, bool) and math.isfinite(x) for x in value))
