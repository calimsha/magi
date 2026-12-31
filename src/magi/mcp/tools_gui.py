"""GUI tools: the pod's X display (the Exegol desktop, or a headless Xvfb).

Every action but a screenshot and the window list is refused while the rules of engagement hold
(`WorkerContext.check_roe`). Typed text, keys and clicks are checked as what the focused field holds since the last
Return (`panes.display_input`). An argument the harness does not take is a refusal; a display or xdotool failure is an
error."""
from __future__ import annotations

from mcp.server.mcpserver import Image

from magi.exec.gui import BUTTONS, KEY_RE, GuiError, GuiRefused
from magi.exec.service import ExecError
from magi.mcp import panes
from magi.mcp.refusal import ToolRefused
from magi.mcp.registry import Bodies


def _g(fn):
    try:
        return fn()
    except GuiRefused as e:
        raise ToolRefused(f"gui: {e}") from None
    except GuiError as e:
        raise ExecError(f"gui: {e}") from None


class GuiTools(Bodies):
    def _gui(self):
        if self.ctx.gui is None:
            from magi.exec.gui import GuiService
            self.ctx.gui = GuiService(self.ex, self.ctx.worker_id)
        return self.ctx.gui

    def gui_screenshot(self, max_width: int = 1280, save: str = "") -> list:
        """Screenshot of the pod's display (§5b): the current screen at `max_width` px, plus its scale. `save`: also
        write the JPEG under evidence/."""
        data, meta = _g(lambda: self._gui().screenshot(max_width, save or None))
        self.ctx.mark_screenshot(data)
        note = (f"display {meta['display']} {meta['width']}x{meta['height']}, shown at scale {meta['scale']:.3f} "
                f"({meta['shown'][0]}x{meta['shown'][1]})"
                + (f"; saved {meta['saved']}" if meta.get("saved") else ""))
        return [Image(data=data, format="jpeg"), note]

    def gui_click(self, x: float, y: float, button: str = "left", double: bool = False) -> str:
        """Click at screenshot coordinates (left | middle | right; double for a double-click). Screenshot again after.
        A click after typed text moves the caret: the field's text is unknown until it is started over (gui_key
        'ctrl+a ctrl+c') and typed again; a middle click pastes."""
        self.ctx.check_roe()
        if button not in BUTTONS:
            raise ToolRefused("gui: button must be left, middle or right")
        return panes.display_input(self.ctx, self.ex, "click", button,
                                   lambda: _g(lambda: self._gui().click(x, y, button, double)))

    def gui_move(self, x: float, y: float) -> str:
        """Move the mouse to screenshot coordinates (hover)."""
        self.ctx.check_roe()
        return _g(lambda: self._gui().move(x, y))

    def gui_scroll(self, x: float, y: float, amount: int = 3) -> str:
        """Scroll at screenshot coordinates: amount > 0 down, < 0 up (notches)."""
        self.ctx.check_roe()
        return _g(lambda: self._gui().scroll(x, y, amount))

    def gui_type(self, text: str) -> str:
        """Type text into the focused window (literal characters; use gui_key for Return/Tab/Escape/shortcuts).
        Destinations in the text (a URL bar, a typed address) are scope-checked like session_send: as the field holds
        them since the last Return, across calls. A script or a target list the line names is read before its Return, a
        relative path from /workspace; one the pod does not hold there is not, and the result says so."""
        self.ctx.check_roe()
        return panes.display_input(self.ctx, self.ex, "type", text, lambda: _g(lambda: self._gui().type(text)))

    def gui_key(self, keys: str) -> str:
        """Press keys: xdotool names, e.g. 'Return', 'Tab', 'ctrl+l', 'alt+F4', 'ctrl+alt+Delete', 'Tab Tab Return'.
        After typed text, arrow/Home/End keys, ctrl+a and paste or undo make the field's text unknown: start it over
        ('ctrl+a ctrl+c', in a terminal as in any program) and type it again before Return."""
        self.ctx.check_roe()
        if not KEY_RE.match(keys):
            raise ToolRefused("gui: keys: xdotool key names like 'Return', 'ctrl+l', 'alt+F4', 'Tab Tab Return'")
        return panes.display_input(self.ctx, self.ex, "key", keys, lambda: _g(lambda: self._gui().key(keys)))

    def gui_windows(self) -> str:
        """Titles of the visible windows on the display."""
        return _g(lambda: self._gui().windows())

    def gui_rdp(self, host: str, username: str, password_ref: str = "", domain: str = "", width: int = 1280,
                height: int = 800) -> str:
        """Open an RDP session to an in-scope host on the display (xfreerdp, runs as a job); then gui_screenshot.
        password_ref is an evidence-file reference — never the password itself."""
        self.ctx.check_roe()
        self.ctx.check_destination(host)
        self.ctx.check_credential(host, password_ref, f"{domain}\\{username}" if domain and username else username)
        return _g(lambda: self._gui().rdp(host, username, password_ref, domain, width, height))

    def gui_vnc(self, host: str, port: int = 5900, password_ref: str = "") -> str:
        """Open a VNC session to an in-scope host on the display (vncviewer, runs as a job); then gui_screenshot.
        password_ref is an evidence-file reference, never the password itself."""
        self.ctx.check_roe()
        self.ctx.check_destination(host)
        self.ctx.check_credential(host, password_ref)
        return _g(lambda: self._gui().vnc(host, port, password_ref))
