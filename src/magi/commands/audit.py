"""The audit trail: a JSON line for each operator action, each mutating web request and each install.

The root's trail is `<engagements root>/.audit.jsonl`. When an engagement is archived, restored or deleted, its lines
follow it (docs/architecture/engagement-directory.md, "Archiving and deleting"). A line whose engagement name is stored
redacted is compared by its `engagement_key`, so engagements whose names redact alike stay apart. A redacted name
without a key belongs to no engagement, and no move takes its line.

An append holds LOCK_FILE shared. A move holds it exclusively while it replaces the trail whole, so no line is lost."""
from __future__ import annotations

import contextlib
import fcntl
import functools
import getpass
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import stat
from collections.abc import Callable, Collection, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal, NamedTuple

from magi.clock import utc_stamp
from magi.commands.paging import page_window
from magi.engagement.layout import archive_ref, engagements, lines_backwards
from magi.fileio import PRIVATE_FILE, flock_within, write_atomic, write_private
from magi.pods.provisioning import Audit
from magi.redaction import REDACTED_SECRET, cut_redacted, redact_secret_text

LOCK_WAIT_S = 30.0               # how long an append or a move waits for the other's hold on LOCK_FILE
AUDIT_FILE = ".audit.jsonl"         # the root's trail
LOCK_FILE = ".audit.lock"           # beside it
KEY_FILE = ".audit.key"             # beside it: the root's private key, hex, 0600
KEY_BYTES = 32
INSTALL = "agent.tool.install"      # the action of an install's line
ENGAGEMENT_TRAIL = "audit.jsonl"    # an archived engagement's lines, in its directory
UA_MAX = 80                         # characters of a user agent kept, after the secret detector
# the actions that record an engagement's archive and its deletion
ARCHIVE_LINES = frozenset({"cmd.archive"})
DELETE_LINES = frozenset({"cmd.delete", "cmd.delete-archived"})

log = logging.getLogger("magi.audit")


def audit_key(root: Path) -> bytes | None:
    """The private key of engagements root `root`, made on first use. None when it can be neither read nor made, or the
    file is not this user's private one: no key is made over a file that is there."""
    path = Path(root) / KEY_FILE
    try:
        try:
            text = _key_text(path)
        except FileNotFoundError:
            # written whole, then linked into place: two first uses agree on the key that lands
            staged = path.with_name(f"{KEY_FILE}.{secrets.token_hex(8)}")
            write_atomic(staged, secrets.token_hex(KEY_BYTES), fsync=True)
            try:
                os.link(staged, path)
            except FileExistsError:
                pass                    # another first use was faster: its key is the root's
            finally:
                staged.unlink(missing_ok=True)
            text = _key_text(path)
        key = bytes.fromhex(text)
        if len(key) != KEY_BYTES:
            raise ValueError(f"{path} holds no key of {KEY_BYTES} bytes")
    except (OSError, ValueError) as e:
        log.warning("audit key of %s unavailable (%s): a redacted engagement name gets no key", root, e)
        return None
    return key


def _key_text(path: Path) -> str:
    """The text of key file `path`. ValueError unless the opened file is a regular one of mode 0600 owned by this uid; a
    link is not followed."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or stat.S_IMODE(st.st_mode) != 0o600 or st.st_uid != os.getuid():
            raise ValueError(f"{path} is not a regular file of mode 0600 owned by uid {os.getuid()}")
        return f.read(4 * KEY_BYTES).decode().strip()


def engagement_key(key: bytes, name: str) -> str:
    """What stands for engagement `name` (`<type>/<slug>`, or an archive's `<type>/<slug>@<stamp>`) on a line that shows
    it redacted: 32 hex digits of its HMAC-SHA256 under the root's key."""
    return hmac.new(key, name.encode(), hashlib.sha256).hexdigest()[:32]


@functools.lru_cache(maxsize=1024)
def _flagged(name: str) -> bool:
    """Whether the secret detector changes engagement name `name`, which is then stored redacted."""
    return redact_secret_text(name) != name


def entry(action: str, detail: str, *, root: Path, method: str, path: str | None, engagement: str | None,
          status: int | None, outcome: str, client: str | None, ua: str, authed: bool, **extra: Any) -> dict[str, Any]:
    """A line for the trail of `root`. The secret detector reads each text whole before it is cut, so no cut leaves a
    prefix of a secret that it would not recognise. `extra` holds the front-end's own fields."""
    named = engagement if engagement is None or not _flagged(engagement) else REDACTED_SECRET
    key = None if named == engagement else audit_key(root)
    keyed = {} if key is None else {"engagement_key": engagement_key(key, str(engagement))}
    return {"ts": utc_stamp(), "action": action, "detail": cut_redacted(detail, 400),
            "method": method, "path": path if path is None else redact_secret_text(path), "engagement": named, **keyed,
            "status": status, "outcome": outcome, "client": client,
            "ua": cut_redacted(ua, UA_MAX), "authed": authed, **extra}


def _locked(root: Path, how: int) -> contextlib.AbstractContextManager[None]:
    """LOCK_FILE of `root` held for the block, `how` being fcntl.LOCK_SH or LOCK_EX. TimeoutError after LOCK_WAIT_S. Not
    re-entrant."""
    return flock_within(Path(root) / LOCK_FILE, how, LOCK_WAIT_S)


def write(root: Path, rec: dict[str, Any]) -> None:
    """Append a line to the root's trail, in one write, so that concurrent writers do not mix within a line. A failure
    is logged and stops nothing."""
    line = (json.dumps(rec, ensure_ascii=False) + "\n").encode()
    try:
        with _locked(root, fcntl.LOCK_SH):
            fd = os.open(Path(root) / AUDIT_FILE, os.O_WRONLY | os.O_APPEND | os.O_CREAT, PRIVATE_FILE)
            try:
                os.write(fd, line)
            finally:
                os.close(fd)
    except OSError:
        log.exception("audit line not written", extra={"audit": rec})


def install_audit(root: Path, *, method: str, path: str | None, engagement: str | None, client: str | None,
                  ua: str) -> Audit:
    """The writer of the audit lines of an install that was asked for by `method`, `path`, `client` and `ua`."""

    def line(outcome: str, detail: str, status: int, **extra: Any) -> None:
        write(root, entry(INSTALL, detail, root=root, method=method, path=path, engagement=engagement, status=status,
                          outcome=outcome, client=client, ua=ua, authed=True, **extra))
    return line


READ_BUDGET = 32 << 20          # bytes read from the end of the file per page view
OUTCOMES = ("ok", "refused", "error", "open")
NO_ENGAGEMENT = "-"             # the engagement filter value for lines that name none (login, settings, stack)
# A line without an `engagement` field names its engagement at the start of its detail, as `<type>/<slug>`.
DETAIL_ENGAGEMENT = re.compile(r"([a-z0-9][a-z0-9_-]*/[A-Za-z0-9][A-Za-z0-9_.@-]*)(?=[\s:]|$)")


def cli_ua() -> str:
    """The `ua` of a CLI audit line. A uid has no login name in magi-core, whose passwd does not list the host's
    user."""
    try:
        user = getpass.getuser()
    except OSError:
        user = f"uid {os.getuid()}"
    return f"magi ({user})"


def noted(action: str, detail: str) -> str | None:
    """The engagement a root command acted on, which its `detail` starts with; None when it names none."""
    m = DETAIL_ENGAGEMENT.match(detail) if action.startswith("cmd.") else None
    return m.group(1) if m else None


@dataclass
class AuditPage:
    rows: list[dict] = field(default_factory=list)          # this page, newest first
    total: int = 0                                           # lines matching the filters
    page: int = 1
    pages: int = 1
    per_page: int = 50
    engagements: list[str] = field(default_factory=list)    # every engagement named in the lines read
    actions: list[str] = field(default_factory=list)        # every action of the lines read
    truncated: bool = False                                  # the file is longer than READ_BUDGET: older lines unread


def _named(rec: dict) -> str | None:
    """The engagement a line names, None when it names none."""
    if "engagement" in rec:
        return str(rec["engagement"]) if rec["engagement"] else None
    m = DETAIL_ENGAGEMENT.match(str(rec.get("detail") or ""))
    return m.group(1) if m else None


Key = Callable[[], bytes | None]   # the root's key, read or made at the first call


def _key(root: Path) -> Key:
    return functools.cache(functools.partial(audit_key, root))


def _id(name: str, key: Key) -> str | None:
    """What a line on engagement `name` is compared by: the name, or its `engagement_key` when the name is stored
    redacted. None when the root's key is unavailable."""
    if not _flagged(name):
        return name
    k = key()
    return None if k is None else engagement_key(k, name)


def _line_id(rec: dict, name: str | None, key: Key) -> str | None:
    """What line `rec`, which names engagement `name`, is compared by. None when it belongs to no engagement: it names
    none, or a redacted name without a key."""
    if ek := rec.get("engagement_key"):
        return str(ek)
    if not name or REDACTED_SECRET in name:
        return None
    return _id(name, key)


def _acts(rec: dict) -> list[str]:
    """The actions of line `rec`, joined there by `; `. A request that no route named goes by its method alone."""
    return [part.partition(" /")[0] for part in str(rec.get("action") or "").split("; ")]


def matches(rec: dict, *, key: Key, engagement: str = "", action: str = "", outcome: str = "") -> bool:
    """Whether line `rec` passes the filters; an empty one passes every line. `engagement` may be the name as shown or
    as written, which also finds the lines that show it redacted."""
    shown = rec.get("engagement") or NO_ENGAGEMENT
    if engagement and shown != engagement and (
            engagement == NO_ENGAGEMENT
            or (want := _id(engagement, key)) is None or _line_id(rec, rec.get("engagement"), key) != want):
        return False
    if outcome and rec.get("outcome") != outcome:
        return False
    return not action or action in _acts(rec)


def read_page(path: Path, *, engagement: str = "", action: str = "", outcome: str = "", page: int = 1,
              per_page: int = 50) -> AuditPage:
    """A page of the lines of trail file `path` that pass the filters, newest first. A torn line is skipped, and a page
    past the last one shows the last."""
    key = _key(path.parent)
    hits: list[dict] = []
    engs: set[str] = set()
    acts: set[str] = set()
    for ln in lines_backwards(path, [READ_BUDGET]):
        try:
            rec = json.loads(ln)
        except json.JSONDecodeError:
            continue
        if not isinstance(rec, dict):
            continue
        rec["engagement"] = _named(rec)
        if rec["engagement"]:
            engs.add(rec["engagement"])
        acts.update(_acts(rec))
        if matches(rec, engagement=engagement, action=action, outcome=outcome, key=key):
            hits.append(rec)
    hits.sort(key=lambda r: str(r.get("ts") or ""), reverse=True)       # a restore appends older lines after newer ones
    page, pages = page_window(len(hits), page, per_page)
    try:
        truncated = path.stat().st_size > READ_BUDGET
    except OSError:
        truncated = False
    return AuditPage(hits[(page - 1) * per_page: page * per_page], len(hits), page, pages, per_page, sorted(engs), sorted(acts - {""}),
                     truncated)


def _lines(path: Path) -> list[bytes]:
    """The non-blank lines of a trail file, [] when there is no file."""
    try:
        data = path.read_bytes()
    except FileNotFoundError:
        return []
    return [ln for ln in data.split(b"\n") if ln.strip()]


def _joined(lines: list[bytes]) -> bytes:
    return b"".join(ln + b"\n" for ln in lines)


def count(path: Path) -> int:
    return len(_lines(path))


def _parsed(ln: bytes) -> dict | None:
    """The JSON object a trail line holds, None for a torn or foreign line."""
    try:
        rec = json.loads(ln)
    except ValueError:
        return None
    return rec if isinstance(rec, dict) else None


def _kept(rec: dict, archived: bool) -> bool:
    """Whether a line stays in the root's trail while the other lines of its engagement move or go: that of a successful
    deletion always, that of a successful archive while the engagement has an archive (`archived`)."""
    if rec.get("outcome") != "ok":
        return False
    parts = set(str(rec.get("action") or "").split("; "))
    return bool(parts & DELETE_LINES or (archived and parts & ARCHIVE_LINES))


class Swept(NamedTuple):
    """What a sweep did, in lines."""
    moved: int      # into the file of their archived engagement
    dropped: int    # of engagements that exist neither live nor archived

    def __str__(self) -> str:
        return f"{self.moved} line(s) moved into their archives, {self.dropped} of removed engagements dropped"


class Trail:
    """The root's trail while LOCK_FILE is held exclusively. A move writes lines to their new file before it takes them
    out of the trail. The others stay in order, a torn one included."""

    def __init__(self, root: Path):
        self.root = Path(root)
        self.path = self.root / AUDIT_FILE
        self.key = _key(self.root)

    def _id(self, name: str) -> str | None:
        return _id(name, self.key)

    def _refile(self, place: Callable[[dict, str], Path | Literal["keep", "drop"]]) -> tuple[int, int]:
        """Move or drop each line as `place` says of it and what it is compared by. A line that belongs to no engagement
        stays. Returns (moved, dropped)."""
        keep: list[bytes] = []
        moves: dict[Path, list[bytes]] = {}
        dropped = 0
        for ln in _lines(self.path):
            rec = _parsed(ln)
            ident = _line_id(rec, _named(rec), self.key) if rec is not None else None
            to = place(rec, ident) if rec is not None and ident else "keep"
            if isinstance(to, Path):
                moves.setdefault(to, []).append(ln)
            elif to == "drop":
                dropped += 1
            else:
                keep.append(ln)
        if moves or dropped:
            for dest, lines in moves.items():
                write_private(dest, _joined(lines), append=True, fsync=True)
            write_atomic(self.path, _joined(keep), fsync=True)
        return sum(map(len, moves.values())), dropped

    def _archives(self) -> dict[str, Path]:
        """The ENGAGEMENT_TRAIL of each archive, by what a line that names it is compared by. `<type>/<slug>` without a
        stamp stands for the newest archive of that engagement."""
        files: dict[str, Path] = {}
        for t, name, d in engagements(self.root, archived=True):     # sorted: an engagement's newest archive comes last
            if (ref := archive_ref(name)) is not None:
                for ident in (self._id(f"{t}/{name}"), self._id(f"{t}/{ref[0]}")):
                    if ident is not None:
                        files[ident] = d / ENGAGEMENT_TRAIL
        return files

    def move_out(self, ref: str, dest: Path) -> int:
        """Move the lines of engagement `ref`, just archived, to `dest`, but for those `_kept` holds back. Returns their
        count."""
        key = self._id(ref)
        return self._refile(lambda rec, ident: dest if ident == key and not _kept(rec, True) else "keep")[0]

    def drop(self, ref: str) -> int:
        """Drop the lines of engagement `ref`, just deleted, but for those `_kept` holds back. Returns their count."""
        key = self._id(ref)
        archived = key in self._archives()
        return self._refile(lambda rec, ident: "drop" if ident == key and not _kept(rec, archived) else "keep")[1]

    def move_in(self, src: Path) -> int:
        """Append the lines of `src`, an archive's file, to the root's trail and remove `src`. Returns their count."""
        lines = _lines(src)
        if lines:
            write_private(self.path, _joined(lines), append=True, fsync=True)
        src.unlink(missing_ok=True)
        return len(lines)

    def sweep(self, names: Collection[str] | None = None) -> Swept:
        """File the lines of the engagements that are not live, or of `names` alone: into their archive, or dropped when
        there is none. A name both live and archived is the live one's."""
        live = {self._id(f"{t}/{s}") for t, s, _d in engagements(self.root)}
        wanted = None if names is None else {self._id(name) for name in names}
        files = self._archives()

        def place(rec: dict, ident: str) -> Path | Literal["keep", "drop"]:
            if (wanted is not None and ident not in wanted) or ident in live or _kept(rec, ident in files):
                return "keep"
            # a key that matches no archive says nothing: the root's key may have been lost and made anew
            if wanted is None and rec.get("engagement_key") and ident not in files:
                return "keep"
            return files.get(ident, "drop")
        return Swept(*self._refile(place))


@contextlib.contextmanager
def rewriting(root: Path) -> Iterator[Trail]:
    """The root's trail with LOCK_FILE held exclusively for the block. Not re-entrant."""
    with _locked(root, fcntl.LOCK_EX):
        yield Trail(root)


def sweep(root: Path) -> Swept:
    """`Trail.sweep` of every engagement, under the trail's lock."""
    with rewriting(root) as trail:
        return trail.sweep()
