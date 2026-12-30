"""Screens for workers: screenshots, mouse and keyboard on the pod's X display.

The display is one whose X server runs in the pod: the Exegol desktop where the pod has one (`pod.desktop`), whose
screen the operator sees too, else a headless Xvfb started on demand. Coordinates are those of the last screenshot,
which is downscaled; its scale is kept in the pod per display, so a resumed session maps a click the same way.

A display script is stopped in the pod once its time is past (`BOUNDED`). The RDP and VNC clients are the worker's jobs.
The calls on one pod are serialised by a pod-side lock (`ExecService.pod_lock`): two workers that share the display, in
one process or in several, never interleave their input or screenshots.
"""
from __future__ import annotations

import base64
import functools
import posixpath
import re
import shlex
from collections.abc import Callable
from typing import Any, Concatenate

from magi.exec.service import POD_FAILURES, RESOLVERS_SH

KEY_RE = re.compile(r"^[A-Za-z0-9_+\-]+( [A-Za-z0-9_+\-]+)*$")
BUTTONS = {"left": 1, "middle": 2, "right": 3}
SCALE_FILE = "/tmp/.magi-gui-scale-{n}"       # the last screenshot's scale for display :n, inside the pod
LOCK = "gui"                                  # the pod lock every GUI call holds for its whole duration
ANSWER_S = 30                                 # seconds a display script may take, under the lock's `LOCK_WAIT_S`
INSTALL_S = 600                               # what installing xdotool may take on top
TYPE_DELAY_MS = 25                            # between two typed characters
# A display script ($2) held in the pod to its seconds ($1), with every process it starts; what it types or clicks may start
# a tool.
BOUNDED = RESOLVERS_SH + 'exec timeout -k 5 "$1" sh -c "$2"'
# The displays whose X server runs in the pod: the lock's pid is a process with `:N` among its arguments. The socket
# directory holds the host's and other pods' displays too (KL-55).
OWN_DISPLAYS = r"""for l in /tmp/.X*-lock; do n=${l#/tmp/.X}; n=${n%-lock}; read -r p < "$l" || continue
  tr '\0' '\n' < "/proc/$p/cmdline" | grep -qx ":$n" && echo "$n"; done 2>/dev/null; true"""


def _serialised[**P, R](fn: Callable[Concatenate[GuiService, P], R]) -> Callable[Concatenate[GuiService, P], R]:
    @functools.wraps(fn)
    def inner(self: GuiService, *a: P.args, **kw: P.kwargs) -> R:
        with self.ex.pod_lock(LOCK):
            return fn(self, *a, **kw)
    return inner


class GuiError(Exception):
    pass


class GuiRefused(GuiError):
    """An argument the display never takes (`evidence_path`), refused before the pod is reached."""


def evidence_path(ref: str) -> str:
    """The pod path of an evidence-file reference (core.md §8), which must lie under /workspace/evidence/ or
    /workspace/loot/. The refusal never echoes the reference, which may be a secret typed in its place."""
    p = posixpath.normpath(ref if posixpath.isabs(ref) else "/workspace/" + ref.strip("/"))
    if p.startswith(("/workspace/evidence/", "/workspace/loot/")):
        return p
    raise GuiRefused("what you passed is no evidence-file path under evidence/ or loot/; `ref:<id>` cannot be resolved "
                     "to a file — pass the evidence/ path")


class GuiService:
    def __init__(self, exec_service: Any, worker_id: str):
        self.ex = exec_service
        self.worker_id = worker_id                # owner of the client jobs rdp/vnc start (killed and reaped as its own)
        self._display: str | None = None
        self._scale: float | None = None          # None until this session's first screenshot: the pod's record is used
        self._size = (0, 0)
        self._tools_ok = False

    # ---------------------------------------------------------------- plumbing
    def _sh(self, script: str, paced: float = 0.0) -> str:
        """What `script` prints, run on the display and stopped in the pod after `ANSWER_S` seconds and `paced` more,
        those its work takes by design."""
        self.ex.require_behind()
        disp, bound = self._display or "", f"{ANSWER_S + paced:g}"
        code, out, err = self.ex.sh(BOUNDED, args=(bound, (f"export DISPLAY={disp}; " if disp else "") + script))
        if code in (124, 137):                    # `timeout`'s own, the second when it took a KILL
            raise GuiError(f"display {disp or '(none yet)'} did not answer within {bound}s: the command was stopped in "
                           "the pod")
        if code != 0:
            raise GuiError((err or out).strip()[-300:] or f"exit {code}")
        return out

    def display(self) -> str:
        """`:N` of the display to drive: the highest whose X server runs in the pod (`OWN_DISPLAYS`), an Xvfb started
        when there is none."""
        if self._display:
            return self._display
        own = self._own_displays()
        if not own:
            self._sh("command -v Xvfb >/dev/null || exit 3; (Xvfb :99 -screen 0 1600x1000x24 -nolisten tcp >/tmp/xvfb.log 2>&1 &); sleep 1.5")
            own = self._own_displays()
        if not own:
            raise GuiError("no X server runs in the pod and Xvfb did not start (its log in the pod: /tmp/xvfb.log)")
        self._display = f":{max(own)}"
        return self._display

    def _own_displays(self) -> list[int]:
        return [int(n) for n in self._sh(OWN_DISPLAYS).split() if n.isascii() and n.isdigit()]

    def ensure_tools(self) -> None:
        if self._tools_ok:
            return
        self.display()
        self._sh("command -v xdotool >/dev/null 2>&1 || (apt-get update -qq >/dev/null 2>&1; "
                 "DEBIAN_FRONTEND=noninteractive apt-get install -y -qq xdotool >/dev/null 2>&1) ; command -v xdotool >/dev/null",
                 paced=INSTALL_S)
        self._tools_ok = True

    def geometry(self) -> tuple[int, int]:
        self.ensure_tools()
        w, h = self._sh("xdotool getdisplaygeometry").split()[:2]
        self._size = (int(w), int(h))
        return self._size

    def _scale_file(self) -> str:
        return SCALE_FILE.format(n=self.display().lstrip(":"))

    # ---------------------------------------------------------------- see
    def screenshot(self, max_width: int = 1280, save: str | None = None) -> tuple[bytes, dict]:
        """(JPEG, meta) of the display at `max_width`; `save`: an evidence-file reference the image also lands at
        (`evidence_path`, before the pod is reached)."""
        return self._screenshot(max_width, evidence_path(save) if save else None)

    @_serialised
    def _screenshot(self, max_width: int, path: str | None) -> tuple[bytes, dict]:
        w, h = self.geometry()
        max_width = max(320, min(int(max_width), 1920))
        scale = min(1.0, max_width / w) if w else 1.0
        out = self._sh(f"printf '%s\\n' {scale!r} > {self._scale_file()}; "
                       f"import -window root -resize {max_width}x jpeg:- 2>/dev/null | base64 -w0")
        self._scale = scale
        data = base64.b64decode(out.strip())
        if not data:
            raise GuiError("empty screenshot (is the display up?)")
        meta = {"display": self._display, "width": w, "height": h, "scale": scale,
                "shown": (round(w * scale), round(h * scale))}
        if path:                                       # evidence capture: the image also lands as a pod file
            try:
                self.ex.put_file(path, data)           # confined to the workspace below, no link followed (`WRITE_PROGRAM`)
            except POD_FAILURES as e:
                raise GuiError(f"screenshot not saved to {path}: {str(e)[-200:]}") from None
            meta["saved"] = path
        return data, meta

    @_serialised
    def windows(self) -> str:
        self.ensure_tools()
        return self._sh("xdotool search --onlyvisible --name . getwindowname %@ 2>/dev/null | sort -u | head -40").strip() or "(no windows)"

    # ---------------------------------------------------------------- act (coordinates in screenshot space)
    def _xy(self, x: float, y: float) -> tuple[int, int]:
        if self._scale is None:                        # no screenshot in this session yet: the display's last one
            try:
                recorded = float(self._sh(f"cat {self._scale_file()} 2>/dev/null || true").strip() or 1.0)
            except ValueError:
                recorded = 1.0
            self._scale = recorded if 0.0 < recorded <= 1.0 else 1.0
        return round(float(x) / self._scale), round(float(y) / self._scale)

    @_serialised
    def move(self, x: float, y: float) -> str:
        self.ensure_tools()
        X, Y = self._xy(x, y)
        self._sh(f"xdotool mousemove {X} {Y}")
        return f"moved to {X},{Y}"

    @_serialised
    def click(self, x: float, y: float, button: str = "left", double: bool = False) -> str:
        self.ensure_tools()
        b = BUTTONS.get(button)
        if b is None:
            raise GuiError("button must be left, middle or right")
        X, Y = self._xy(x, y)
        self._sh(f"xdotool mousemove {X} {Y} click {'--repeat 2 --delay 80 ' if double else ''}{b}")
        return f"{'double-' if double else ''}{button} click at {X},{Y}"

    @_serialised
    def scroll(self, x: float, y: float, amount: int) -> str:
        self.ensure_tools()
        X, Y = self._xy(x, y)
        n = max(1, min(abs(int(amount)), 20))
        self._sh(f"xdotool mousemove {X} {Y} click --repeat {n} --delay 40 {5 if int(amount) > 0 else 4}")
        return f"scrolled {'down' if int(amount) > 0 else 'up'} {n} at {X},{Y}"

    @_serialised
    def type(self, text: str) -> str:
        self.ensure_tools()
        if not text:
            return "nothing typed"
        b64 = base64.b64encode(text.encode()).decode()
        self._sh(f"echo {b64} | base64 -d | xdotool type --delay {TYPE_DELAY_MS} --file -",
                 paced=4 * TYPE_DELAY_MS / 1000 * len(text))
        return f"typed {len(text)} chars"

    @_serialised
    def key(self, keys: str) -> str:
        self.ensure_tools()
        if not KEY_RE.match(keys):
            raise GuiError("keys: xdotool key names like 'Return', 'ctrl+l', 'alt+F4', 'Tab Tab Return'")
        self._sh(f"xdotool key --clearmodifiers -- {keys}")
        return f"pressed {keys}"

    def rdp(self, host: str, username: str, password_ref: str = "", domain: str = "", width: int = 1280, height: int = 800) -> str:
        """Start an RDP client on the display as a job. `password_ref` is an evidence-file reference, never the
        password: the pod's shell reads the file at run time, so the secret lands in no command string or transcript."""
        return self._rdp(host, username, evidence_path(password_ref) if password_ref else "", domain, width, height)

    @_serialised
    def _rdp(self, host: str, username: str, password_file: str, domain: str, width: int, height: int) -> str:
        self.ensure_tools()
        pw = f' /p:"$(cat {shlex.quote(password_file)})"' if password_file else ""
        cmd = (f"DISPLAY={self._display} xfreerdp /v:{shlex.quote(host)} /u:{shlex.quote(username)}"
               + pw + (f" /d:{shlex.quote(domain)}" if domain else "")
               + f" /size:{int(width)}x{int(height)} /cert:ignore +clipboard /log-level:WARN")
        jid = self.ex.job_start(cmd, worker_id=self.worker_id, label=f"rdp {host}")
        return f"rdp client started as job {jid}; take a screenshot in a few seconds"

    def vnc(self, host: str, port: int = 5900, password_ref: str = "") -> str:
        """Start a VNC viewer on the display as a job. `password_ref` refers to a plaintext evidence file; `-passwd`
        takes an obfuscated one, so the job makes that in the pod and removes it on exit."""
        return self._vnc(host, port, evidence_path(password_ref) if password_ref else "")

    @_serialised
    def _vnc(self, host: str, port: int, password_file: str) -> str:
        self.ensure_tools()
        # One name per `command -v`: a POSIX sh such as dash describes only the first of several.
        code, out, _err = self.ex.sh("command -v vncviewer || command -v xtigervncviewer || command -v xtightvncviewer")
        viewer = (out.strip().splitlines() or [""])[0].strip() or ""
        if code != 0 or not viewer:
            raise GuiError("no VNC client in pod (vncviewer/xtigervncviewer/xtightvncviewer): "
                           "surface the missing tool (rules/core.md §5), do not improvise one")
        if password_file:
            src = shlex.quote(password_file)
            cmd = ('tmp=/tmp/.vncpw-$$.vnc; trap \'rm -f "$tmp"\' EXIT; '     # $$: the job shell's pid, one file per job
                   f'vncpasswd -f < {src} > "$tmp" && chmod 600 "$tmp" && '
                   f'DISPLAY={self._display} {shlex.quote(viewer)} {shlex.quote(host)}::{int(port)} -passwd "$tmp"')
        else:
            cmd = f"DISPLAY={self._display} {shlex.quote(viewer)} {shlex.quote(host)}::{int(port)}"
        jid = self.ex.job_start(cmd, worker_id=self.worker_id, label=f"vnc {host}")
        return f"vnc client ({viewer}) started as job {jid}; take a screenshot in a few seconds"


def solid_png(rgb: tuple[int, int, int] = (220, 30, 30), size: int = 96) -> bytes:
    """A solid-colour PNG without any imaging dependency (used by the runtime's image pass-through probe)."""
    import struct
    import zlib

    def chunk(tag: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)

    row = b"\x00" + bytes(rgb) * size
    raw = row * size
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", size, size, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b""))
