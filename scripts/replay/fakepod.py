"""The fake pod of the replay: an `ExecService` of the code root under test whose pod side is emulated. Nothing here
reaches Docker, a network or a real shell; README.md ("The fake pod") lists what it answers. It imports the code root's
`magi`, which has to be on sys.path first."""
from __future__ import annotations

import contextlib
import hashlib
import importlib.util
import posixpath
import re
import shlex
import sys
import unicodedata
from collections.abc import Callable, Collection
from pathlib import Path
from types import ModuleType

from magi.exec import service
from magi.exec.service import ExecError, ExecResult, ExecService, FileSlice


def _load(name: str, path: Path) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None, path
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


# This checkout's walk, file readers and session readers with every module they import, each after those it imports.
_EXTRACT = "magi.exec.extract"
_WALKED = ("magi.addresses", "magi.yamlio", *(f"{_EXTRACT}.{name}" for name in (
    "specs", "tables", "shell", "trace", "arguments", "resolve", "hosts", "walk", "files", "session")))


def _own_walk() -> tuple[ModuleType, ModuleType, ModuleType, ModuleType, ModuleType]:
    """This checkout's walk, file readers, shell lexer, tool rows and session readers, loaded apart from the code root
    under test, so that the pod a line leaves behind is the same for every code root."""
    src = Path(__file__).resolve().parents[2] / "src"
    saved = {key: sys.modules.get(key) for key in _WALKED}
    attrs = {key: getattr(sys.modules.get(key.rpartition(".")[0]), key.rpartition(".")[2], None) for key in _WALKED}
    try:
        for key in _WALKED:
            *package, name = key.split(".")
            path = src.joinpath(*package, name)
            module = _load(f"_replay_{name}", path / "__init__.py" if path.is_dir() else path.with_suffix(".py"))
            sys.modules[key] = module
            # `from magi import yamlio` takes the package's attribute before sys.modules
            if (parent := sys.modules.get(".".join(package))) is not None and attrs[key] is not None:
                setattr(parent, name, module)
        return (sys.modules[f"{_EXTRACT}.walk"], sys.modules[f"{_EXTRACT}.files"], sys.modules[f"{_EXTRACT}.shell"],
                sys.modules[f"{_EXTRACT}.specs"], sys.modules[f"{_EXTRACT}.session"])
    finally:
        for key, module in saved.items():
            if module is None:
                sys.modules.pop(key, None)
            else:
                sys.modules[key] = module
            if (parent := sys.modules.get(key.rpartition(".")[0])) is not None and attrs[key] is not None:
                setattr(parent, key.rpartition(".")[2], attrs[key])


_WALK, _FILES, _SHELL, _SPECS, _SESSION = _own_walk()
remote_shell = _SESSION.remote_shell
# The words bash runs itself: none needs a row.
BASH_OWN = _FILES.T.KEYWORDS | _FILES.T.BUILTINS
_ROW_NAMES = frozenset(_SPECS.by_name())
_ROW_PATTERNS = tuple(r.pattern.compiled() for r in _SPECS.rows() if r.pattern is not None)
_EXPANDS = re.compile(r"[$`]")


def _rowed(name: str) -> bool:
    """Whether a tool row names program `name`, a version after the name left out, as `resolve.row` reads it."""
    return (name in _ROW_NAMES or any(p.fullmatch(name) for p in _ROW_PATTERNS)
            or name.rstrip("0123456789.") in _ROW_NAMES)


class _EachWritten(set):
    """A `_Hold.seen` that has seen nothing, so that a text the line writes twice (`$(x) $(x)`) is counted twice."""

    def __contains__(self, key: object) -> bool:
        return False

    def add(self, key: object) -> None:
        return


def unrowed(text: str) -> tuple[int, list[str]]:
    """(how many command words of `text` name a program, those of them no tool row names), a command's word being its
    program past its wrappers. A word that holds an expansion or a `/` names no program here."""
    named, out = 0, []
    line = _WALK.Line(text.replace("\0", ""))
    hold = _WALK._Hold(line._text)
    hold.seen = _EachWritten()
    for held in hold.read(line.text):
        if held.read is None:
            continue
        for c, ran in zip(held.read.commands, held.ran, strict=True):
            for k in (c.word, *(r.word for r in ran[1:])):
                if k >= len(c.words) or "/" in c.argv[k] or _EXPANDS.search(c.words[k].text):
                    continue
                name = _SHELL.command_name(c.argv[k])
                if not name:
                    continue
                named += 1
                if not _rowed(name) and name not in BASH_OWN:
                    out.append(name)
    return named, out


WORKSPACE = "/workspace"
POD_HOME = "/root"
QUARANTINE = f"{WORKSPACE}/loot/pocs"
BUILDS = f"{WORKSPACE}/builds"
# Where a worker's own files live: a path there the replay never saw written is missing. Any other absolute path is the
# pod image's and exists.
_WORKER_SPACE = ("/workspace", "/tmp", "/var/tmp", "/dev", "/proc", "/sys", "/run", "/root", "/home")
# The container's creation, 2000-01-01T00:00:00Z in nanoseconds: a file a worker wrote changed after it, one of the pod
# image before it.
BORN = 946_684_800 * 10**9
# What is not on the container's root filesystem: the workspace's bind mount and the kernel's filesystems.
_MOUNTED = ("/workspace", "/dev", "/proc", "/sys", "/run")

_SESSION = r"magi-[A-Za-z0-9_-]{1,40}"                    # a worker session's tmux session name
_TARGET = rf"=?({_SESSION}):?"                            # its pane's target, bare or exact: group 1 is the name
_SENTINEL = re.compile(r"__MAGI_RUN_FILE_[0-9a-f]+__")
_CHDIR = re.compile(r"__MAGI_CHDIR_[0-9a-f]+__")
_SEND_KEYS = re.compile(rf'tmux send-keys -t {_TARGET} -H "\$@"( && tmux send-keys -t =?\1:? Enter)?')
_NEW_SESSION = re.compile(rf"tmux new-session -d -s ({_SESSION}) -c (\S+|'[^']*') -x (\d+) -y (\d+) ")
_KILL_SESSION = re.compile(rf"tmux kill-session -t {_TARGET}")
_SNAPSHOT = re.compile(rf"capture-pane -p -J -t {_TARGET} -S -(\d+);")
_RUN_CD = re.compile(r'cd (.+?) 2>/dev/null \|\| cd /workspace; for f in "\$@"; do ')
_RUN_SIZE = re.compile(r"-size \+(\d+)c")                # a file larger than this is answered as too large
_RUN_HEAD = re.compile(r"head -c (\d+) ")
_RUN_ALONE = re.compile(r'case " ([0-9 ]*) " in \*" \$n "\*\)')   # the paths read through a descriptor, by number
_RUN_AGAIN = re.compile(r"__MAGI_RUN_AGAIN_[0-9a-f]+__")       # the change time taken again after the content
_PANE_CWD = re.compile(rf"\"\$\(tmux display-message -p -t {_TARGET} '#\{{pane_current_path\}}'\)\"")
SHELL = "zsh"                                             # a pane's own shell, in front until a client takes it
_EXIT = re.compile(r"\s*(?:exit|logout)(?:\s+\d+)?\s*")  # a line that ends the shell a client opened on another machine
_UNNAMED = re.compile(r"[$`*?~\[{]")                       # a written path the fake pod cannot name: no file it holds


def sha(text: str) -> str:
    return hashlib.sha1(text.encode("utf-8", "replace")).hexdigest()[:16]


def _worker_space(path: str) -> bool:
    return any(path == p or path.startswith(p + "/") for p in _WORKER_SPACE)


def _norm(path: str, cwd: str) -> str:
    return posixpath.normpath(path if path.startswith("/") else posixpath.join(cwd, path))


def _placer(cmd: str) -> Callable[[str], str]:
    """Names a path line `cmd` writes from where the line starts: a relative one lies under the directory the line's
    `cd`s leave the first command that names it in. Every `cd` is taken to succeed."""
    line = _WALK.Line(cmd)
    words = [t for t in line.itself.tokens if t.kind == "word"]
    where = line.where()

    def placed(path: str) -> str:
        if path.startswith(("/", "~")):
            return path
        named = [t for t in words if _SHELL.unquote(t.text) == path] or [
            t for t in words if _SHELL.unquote(t.text).endswith(path)]          # joined to its option: -oout, of=out
        return _SHELL.at_path(where(named[0].span[0]), path) if named else path

    return placed


def resolved_place(r: str) -> str:
    """What the shell of `pocguard.RESOLVED_PLACE` prints for the resolved path `r`: "Q" under the PoC quarantine,
    "B:<dir>" under builds/, "" elsewhere."""
    if r == QUARANTINE or r.startswith(QUARANTINE + "/"):
        return "Q"
    if r.startswith(BUILDS + "/"):
        rest = r[len(BUILDS) + 1:]
        if "/" in rest:
            b = rest.split("/", 1)[0]
            return "B:" + ("" if re.search(r"[^A-Za-z0-9-]", b) else b)
        return "B:"
    return ""


class Editor:
    """The shell line editor of one pane: the line it shows after the keys it was sent. A key it does not model, Tab
    included, leaves the line as it is. `fg` is the shell, or the client of a shell on another machine."""

    def __init__(self, cwd: str, width: int, height: int, on_submit: Callable[[Editor, str], None]) -> None:
        self.cwd = cwd
        self.width, self.height = width, height
        self.line = ""
        self.caret = 0
        self.fg = SHELL
        self.on_submit = on_submit

    def prompt_line(self) -> str:
        return ("$ " + self.line).rstrip()

    def _insert(self, s: str) -> None:
        self.line = self.line[:self.caret] + s + self.line[self.caret:]
        self.caret += len(s)

    def type(self, keys: str) -> None:
        i = 0
        while i < len(keys):
            ch = keys[i]
            i += 1
            if ch == "\x1b":
                if keys.startswith("[", i):
                    j = i + 1
                    while j < len(keys) and keys[j] in "0123456789;?":
                        j += 1
                    params, final = keys[i + 1:j], keys[j:j + 1]
                    i = j + 1
                elif keys.startswith("O", i):
                    params, final, i = "", keys[i + 1:i + 2], i + 2
                else:
                    i += 1                                   # Alt-<key>: nothing this line model follows
                    continue
                if final == "D":
                    self.caret = max(0, self.caret - 1)
                elif final == "C":
                    self.caret = min(len(self.line), self.caret + 1)
                elif final == "H" or (final == "~" and params in ("1", "7")):
                    self.caret = 0
                elif final == "F" or (final == "~" and params in ("4", "8")):
                    self.caret = len(self.line)
                elif final == "~" and params == "3":         # Delete
                    self.line = self.line[:self.caret] + self.line[self.caret + 1:]
            elif ch in "\r\n":
                self.on_submit(self, self.line)
                self.line, self.caret = "", 0
            elif ch in "\x7f\b":
                if self.caret:
                    self.line = self.line[:self.caret - 1] + self.line[self.caret:]
                    self.caret -= 1
            elif ch in "\x15\x03":
                self.line, self.caret = "", 0
            elif ch == "\x17":
                head = re.sub(r"\S*\s*$", "", self.line[:self.caret])
                self.line, self.caret = head + self.line[self.caret:], len(head)
            elif ch == "\x01":
                self.caret = 0
            elif ch == "\x05":
                self.caret = len(self.line)
            elif unicodedata.category(ch)[0] != "C":
                self._insert(ch)

    def snapshot(self, history: int) -> str:
        """What the product's `session_line` script prints for this pane: its sizes and cursor, the rows joined at tmux's
        wrap marks, then each row alone below `history` rows. zsh wraps a line without a wrap mark, so no row is joined."""
        text = "$ " + self.line
        rows = [text[i:i + self.width] for i in range(0, len(text), self.width)] or [""]
        rows = (rows + [""] * self.height)[:self.height]
        y = (2 + self.caret) // self.width
        each = [rows[0]] * history + rows
        return (f"{self.height}\n{y} {self.width} {self.height} 0\n"
                + "".join(r + "\n" for r in rows) + "".join(r + "\n" for r in each))


class Effects:
    """What reached the pod and the display during one call, which `diff.py` compares between two code roots."""

    def __init__(self) -> None:
        self.items: list[list] = []

    def add(self, kind: str, text: str = "", *extra) -> None:
        self.items.append([kind, text[:200], sha(text), *extra])

    def take(self) -> list[list]:
        out, self.items = self.items, []
        return out


class FakeGui:
    """The display's input tools, each with a fixed answer."""

    def __init__(self, effects: Effects) -> None:
        self.effects = effects

    def click(self, x, y, button, double):
        self.effects.add("gui.click", f"{x},{y},{button},{bool(double)}")
        return f"clicked {button} at {x},{y}"

    def type(self, text):
        self.effects.add("gui.type", text)
        return f"typed {len(text)} chars"

    def key(self, keys):
        self.effects.add("gui.key", keys)
        return f"pressed {keys}"

    def rdp(self, host, username, password_ref, domain, width, height):
        self.effects.add("gui.rdp", f"{host}|{username}|{password_ref}|{domain}|{width}x{height}")
        return "rdp client (xfreerdp) started as job 20260101-000000-0000ff; take a screenshot in a few seconds"

    def vnc(self, host, port, password_ref):
        self.effects.add("gui.vnc", f"{host}|{port}|{password_ref}")
        return "vnc client (vncviewer) started as job 20260101-000000-0000fe; take a screenshot in a few seconds"


class ReplayPod(ExecService):
    """With `pane="line"`, `session_line` is the editor's line; with `"rows"` it is the code root's own `session_line`,
    which reads the snapshot the editor makes."""

    def __init__(self, name: str, effects: Effects, *, pane: str = "line", self_addresses: Collection[str] = ()) -> None:
        super().__init__(name)
        self.pane = pane
        self.effects = effects
        self.addresses = frozenset(self_addresses)
        self.files: dict[str, str] = {}
        self.panes: dict[str, Editor] = {}
        self.gaps: list[str] = []
        self.unknown: set[str] = set()        # files a command wrote (redirects, tee, -o...): there, content unknown
        self.found = False                    # the archived call got its tool's own result: a file it runs was there
        self.dirs: set[str] = set()           # directories the archived run recorded: there, even when they hold nothing
        self._jobs = 0

    # ------------------------------------------------------------------ what the scope check reads off the pod
    def self_addresses(self) -> set[str]:
        return set(self.addresses)

    def routes(self):
        return []                             # the archive holds no routing table: a host's neighbours are its /16's

    def resolve_many(self, names):
        return {n: (set(), "") for n in names}

    def created_ns(self) -> int | None:
        return BORN

    def pod_lock(self, name, *, wait=0):
        return contextlib.nullcontext()

    def shell_env_prelude(self) -> str:
        return ""

    # ------------------------------------------------------------------ sh: every script answered, none run
    def sh(self, script: str, *, args=(), stdin: bytes | None = None) -> tuple[int, str, str]:
        script, args = script.removeprefix(getattr(service, "RESOLVERS_SH", "")), list(args)     # what each start of a newer root writes first
        if (m := re.fullmatch(r"realpath -m (.+)", script)):
            return 0, posixpath.normpath(shlex.split(m.group(1))[0]) + "\n", ""
        if (m := _SENTINEL.search(script)) and "head -c" in script:
            return 0, self._run_files(script, m.group(0), args), ""
        if (m := _CHDIR.search(script)):
            return 0, self._chdirs(script, m.group(0), args), ""
        if "tmux " in script:
            return self._tmux(script, args)
        if "ps -ww -e -o pid=" in script:            # the processes of the pipeline runs' jobs (`service.job_processes`)
            jobs = {500 + 10 * k: j for k, j in enumerate(args)}
            return 0, "\n".join([*(f"job {j} {p}" for p, j in jobs.items()), "--",
                                 *(f"{p + 1} {p} {p} {p} nuclei -silent -l /workspace/targets.txt" for p in jobs), "--",
                                 *(f"{p + 1} nuclei" for p in jobs)]) + "\n", ""
        if 'cve_guard "$1" "$1/$2" || exit' in script:                                  # poc_fetch's download
            digest = hashlib.sha256("|".join(args).encode()).hexdigest()
            return 0, f"{digest}  {args[0]}/{args[1]}\n1234\n", ""
        if script.startswith("t=$(mktemp)") and "curl" in script:                       # advisory_fetch
            return 0, "200 \n<html><body>advisory page</body></html>", ""
        return 0, "", ""

    def _cwd(self, script: str) -> str:
        """The directory a `linecheck` read script starts from, as its opening `cd` says."""
        cwd = WORKSPACE
        if (m := _RUN_CD.search(script)):
            where = m.group(1)
            if (pm := _PANE_CWD.fullmatch(where)):
                cwd = self.panes[pm.group(1)].cwd if pm.group(1) in self.panes else WORKSPACE
            else:
                with contextlib.suppress(ValueError):
                    cwd = _norm(shlex.split(where)[0], WORKSPACE)
        return cwd

    @staticmethod
    def _home(f: str) -> str:
        return POD_HOME if f == "~" else POD_HOME + "/" + f[2:] if f.startswith("~/") else f

    def _chdirs(self, script: str, sentinel: str, dirs: list[str]) -> str:
        """The answer to the directory read of `linecheck._Chdirs`: `<sentinel>+` for each directory the fake pod has,
        `<sentinel>-` for any other."""
        cwd = self._cwd(script)
        self.effects.add("read-dirs", "\n".join(dirs), cwd)
        held = [*self.files, *self.unknown]
        out = []
        for d in dirs:
            r = _norm(self._home(d), cwd)
            there = (not _worker_space(r) or r in _WORKER_SPACE or r == "/"
                     or r in self.dirs or any(p.cwd == r for p in self.panes.values())
                     or any(f.startswith(r + "/") for f in held))
            out.append(f"{sentinel}{'+' if there else '-'}\n")
        return "".join(out)

    def _run_files(self, script: str, sentinel: str, paths: list[str]) -> str:
        """The answer to the run-file read of `linecheck._read_run_files`: for each path `<sentinel>`, `+` (`!` when it
        is too large, `-` when it is no file), its place and, where the script asks it, its change time, then its text."""
        cwd = self._cwd(script)
        self.effects.add("read-files", "\n".join(paths), cwd)
        size, head = _RUN_SIZE.search(script), _RUN_HEAD.search(script)
        alone, again = _RUN_ALONE.search(script), _RUN_AGAIN.search(script)
        held = {int(n) for n in alone.group(1).split()} if alone and again else set()
        out = []
        for n, f in enumerate(paths, 1):
            f = self._home(f)
            r = _norm(f, cwd)
            place = resolved_place(r)
            if self.found and _worker_space(r) and r not in self.files:
                self.unknown.add(r)
            if r in self.files or r in self.unknown or (r.startswith("/") and not _worker_space(r)):
                # one a command wrote, or the pod image's own, reads as a binary that names nothing
                text = self.files.get(r, "\0binary")
                limit = int(head.group(1)) if head else len(text)
                big = size is not None and len(text.encode("utf-8")) > int(size.group(1))
                read = n in held and f != "-" and not f.startswith("/proc/") and not r.startswith("/proc/")
                t = self._changed(r) if read else ""
                foot = f"{again.group(0)}{t}" if t and again else ""
                out.append(f"{sentinel}{'!' if big else '+'}{place}{' ' if again else ''}{t}\n{text[:limit]}{foot}")
            else:
                out.append(f"{sentinel}-{place}\n")
        return "".join(out)

    def _changed(self, r: str) -> str:
        """The change time of file `r` as `find -printf %C@` prints it; "" off the container's root filesystem."""
        if any(r == m or r.startswith(m + "/") for m in _MOUNTED):
            return ""
        at = BORN + 10**9 if r in self.files or r in self.unknown else BORN - 10**9
        return f"{at // 10**9}.{at % 10**9:09d}0"

    # ------------------------------------------------------------------ tmux
    def _tmux(self, script: str, args: list[str]) -> tuple[int, str, str]:
        if script == "tmux -V":
            return 0, "tmux 3.2a\n", ""
        if (m := _SEND_KEYS.fullmatch(script)):
            try:
                text = bytes(int(a, 16) for a in args).decode("utf-8", "replace")
            except ValueError:
                return self._gap(f"send-keys -H got a non-hex argument: {args[:5]}")
            return self._send(m.group(1), text, bool(m.group(2)))
        if (m := _NEW_SESSION.search(script)):
            if m.group(1) not in self.panes:
                cwd = _norm(shlex.split(m.group(2))[0], WORKSPACE)
                self.panes[m.group(1)] = Editor(cwd, int(m.group(3)), int(m.group(4)), self._submitted)
                return 0, "new\n", ""
            return 0, "", ""
        if (m := _KILL_SESSION.fullmatch(script)):
            if self.panes.pop(m.group(1), None) is None:
                return 1, "", f"can't find session: {m.group(1)[len('magi-'):]}"
            return 0, "", ""
        if (m := _SNAPSHOT.search(script)):
            pane = self.panes.get(m.group(1))
            return (0, pane.snapshot(int(m.group(2))), "") if pane else (3, "", f"can't find pane: {m.group(1)}")
        return self._gap(f"an unrecognised tmux script: {script[:160]!r}")

    def _gap(self, what: str) -> tuple[int, str, str]:
        self.gaps.append(what)
        return 1, "", f"replay harness gap: {what}"

    def _send(self, session: str, text: str, enter: bool) -> tuple[int, str, str]:
        pane = self.panes.get(session)
        if pane is None:
            return 1, "", f"can't find pane: {session}"
        self.effects.add("tmux.send", text, enter)
        pane.type(text)
        if enter:
            pane.type("\r")
        return 0, "", ""

    def session_of(self, name: str) -> str:
        """The tmux session name of worker session `name`, by which the panes are keyed, in whichever spelling the code
        root sends its target. ExecError for a name no pane can carry."""
        target = re.fullmatch(_TARGET, self.session_target(name))
        assert target is not None, self.session_target(name)
        return target.group(1)

    def _pane(self, name: str, what: str) -> Editor:
        session = self.session_of(name)
        pane = self.panes.get(session)
        if pane is None:
            raise ExecError(f"{what} failed: can't find pane: {session}")
        return pane

    def session_line(self, name: str) -> str:
        try:
            line = super().session_line(name) if self.pane == "rows" else self._pane(name, "session_line").prompt_line()
        except ExecError as e:
            self.effects.add("pane.read", f"{type(e).__name__}: {e}")
            raise
        self.effects.add("pane.read", line)
        return line

    def session_command(self, name: str) -> str:
        fg = self._pane(name, "session_command").fg
        self.effects.add("pane.fg", fg)
        return fg

    def session_shell(self, name: str) -> str:
        """The pane's own shell while that is in front. Only an OLD code root's delete guard asks it."""
        fg = self._pane(name, "session_shell").fg
        return fg if fg == SHELL else ""

    def session_path(self, name: str) -> str:
        cwd = self._pane(name, "session_path").cwd
        self.effects.add("pane.path", cwd)
        return cwd

    # ------------------------------------------------------------------ jobs and files
    def _job(self, cmd: str, cwd: str | None) -> tuple[str, str]:
        wd = self._confine(cwd or self.workspace)
        self._jobs += 1
        self.effects.add("run", cmd, wd)
        self._ran(cmd, wd)
        return f"20260101-000000-{self._jobs:06x}", wd

    def _ran(self, cmd: str, cwd: str) -> None:
        """Take `cmd` as run in `cwd`: the files its here-docs write hold their text, and the other files it visibly
        writes exist with their content unknown."""
        try:
            line = _WALK.walk(cmd)
            docs, paths = line.heredocs(), _FILES.written_paths(line)
        except Exception as e:  # noqa: BLE001 - the product's own extractors: a failure is a harness gap
            self.gaps.append(f"extracting what {cmd[:60]!r} writes raised {type(e).__name__}: {e}")
            return
        placed = _placer(cmd)
        for d in docs:
            if d.path and not d.runs and not _UNNAMED.search(full := placed(d.path)):
                self.files[_norm(full, cwd)] = d.body
        for p in paths or []:
            if "=" not in p and not p.startswith("-") and not _UNNAMED.search(full := placed(p)):  # `-o Opt=value`
                r = _norm(full, cwd)
                if r not in self.files and not r.startswith(("/dev/", "/proc/", "/sys/")):
                    self.unknown.add(r)

    def _submitted(self, pane: Editor, line: str) -> None:
        """`pane` runs `line` at Enter. While a client's shell on another machine is in front the line runs there and
        leaves the pod as it is."""
        if pane.fg != SHELL:
            if _EXIT.fullmatch(line):
                pane.fg = SHELL
            return
        self._ran(line, pane.cwd)
        moved = self._home(_WALK.Line(line + "\n").where()(len(line) + 1))
        if moved and not _UNNAMED.search(moved):
            pane.cwd = _norm(moved, pane.cwd)
        if client := remote_shell(_WALK.walk(line), lambda a: a in self.addresses):
            pane.fg = client

    def job_start(self, cmd, *, cwd=None, worker_id="operator", label=""):
        return self._job(cmd, cwd)[0]

    def run(self, cmd, *, cwd=None, timeout=None, worker_id="operator"):
        jid, _ = self._job(cmd, cwd)
        return ExecResult(jid, "done", 0, "", "", 0.0)

    def read_file(self, path, *, offset=1, limit=200):
        p = self._confine(path)
        if p not in self.files:
            raise ExecError(f"cannot read {path}: not a file")
        lines = re.findall(r"[^\n]*\n|[^\n]+", self.files[p])
        first = max(1, int(offset))
        return FileSlice("".join(lines[first - 1:first - 1 + max(1, int(limit))]), len(lines))

    def write_file(self, path, content, *, worker_id="operator"):
        p = self._confine(path)
        self.effects.add("write_file", content, p)
        self.files[p] = content
        return p

    def edit_file(self, path, old, new, *, worker_id="operator", check=None):
        p = self._confine(path)
        if p not in self.files:
            raise ExecError(f"cannot read {path}")
        cur = self.files[p]
        if (n := cur.count(old)) != 1:
            raise ExecError(f"edit: old text must match exactly once (matches: {n})")
        text = cur.replace(old, new)
        if check is not None:
            check(text)
        self.effects.add("edit_file", new, p)
        self.files[p] = text
        return p

    def seed(self, path: str, content: str) -> None:
        """Give a workspace file the replay never saw written `content`, unless the fake pod holds it already."""
        with contextlib.suppress(ExecError):
            self.files.setdefault(self._confine(path), content)

    def know_dirs(self, paths: Collection[str]) -> None:
        """Have each of `paths`, absolute directories the archived run recorded, and every directory above it exist."""
        for path in paths:
            while path not in self.dirs and path not in ("", "/", "."):
                self.dirs.add(path)
                path = posixpath.dirname(path)

    def held(self, path: str) -> str | None:
        """The content of the workspace file `path`, None when the fake pod does not hold it."""
        with contextlib.suppress(ExecError):
            return self.files.get(self._confine(path))
        return None

    def put(self, path: str, content: str) -> None:
        with contextlib.suppress(ExecError):
            self.files[self._confine(path)] = content
