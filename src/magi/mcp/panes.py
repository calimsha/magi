"""The unfinished line of each terminal session and of the display's focused field, followed across the calls that type
into them, so that a line is checked whole before the key that runs it is sent. When a line is known from its keys and
when it is read back off its pane is told in docs/architecture/scope.md, "Session lines".
- What a pane holds is kept for the life of the process, so a resumed worker inherits it.
- A session also keeps the variables of the lines that passed and ran, the client that opened a shell on another machine
  and the lines that handed the terminal over. Opening or closing the session clears them.
- The display has no line that can be read. Its text must be literal, and its unfinished field is checked at every call, so
  a destination typed in pieces may be refused at a prefix.
- A key other than Enter that may run the typed line (`_may_run`) is held to the checks of an Enter."""
from __future__ import annotations

import asyncio
import contextlib
import functools
import re
import threading
import unicodedata
from collections.abc import AsyncIterator, Callable
from dataclasses import dataclass, field, replace
from typing import Any, Literal

from magi.exec.extract import Env, remote_shell, shell_changes, unquote
from magi.exec.extract.resolve import tool_word
from magi.exec.extract.walk import Line, walk
from magi.exec.service import ExecService

from . import place, reconguard
from .calltext import CallText, Handed, on_display
from .linecheck import (
    DISPLAY,
    FIELD,
    TYPED,
    _remote_pane,
    check_in_terminal,
    check_pane_line,
    passes,
    session_shell,
)
from .refusal import ToolRefused
from .registry import Order

# What gui_key and gui_click do to the display's field, as `_assemble` input: the caret moved; text came that the keys do not
# spell (a paste, a recalled line); Ctrl-A, which selects a program's field and goes to the start of a terminal's line.
_CARET, _UNKNOWN, _CTRL_A = "\x02", "\x05", "\x01"
_CTRL_C = "\x03"
_SHORTCUT = "\x06"                # a terminal on the display hands its shell a key that may run the line (`_may_run`)
# Control characters `_assemble` follows on the display; any other one is refused.
_GUI_CONTROLS = "\r\n\t\b\x7f\x15\x03\x17\x04\x0c\x1a"
_WORD_RUBOUT = re.compile(r"[^ \t]*[ \t]*$")
# Ctrl-C, Ctrl-Z and Ctrl-\: the terminal turns them into a signal and discards the input the shell has not read yet.
_SIGNAL_KEYS = "\x03\x1a\x1c"
# The control keys that the line editors of bash and zsh bind to an edit, a motion or a search. Any other may run the line,
# or put it aside to come back unseen at a later prompt (`_may_run`).
_EDIT_KEYS = "\0\x01\x02\x05\x06\x07\b\t\x0b\x0c\x0e\x10\x12\x13\x14\x15\x16\x17\x19\x1d\x1e\x1f\x7f"
_ESC = "\x1b"
_XDO_VALUE_OPTS = ("-w", "--window", "--delay", "--repeat", "--repeat-delay", "--duration")


def _pod_key(ex) -> str:
    return getattr(ex, "container_name", None) or f"exec-{id(ex)}"


def _display_key(ex) -> tuple[str, ...]:
    return ("display", _pod_key(ex))


def _session_pane(ex, name: str) -> tuple[str, ...]:
    return ("session", _pod_key(ex), name)


def _session_key(ex, name: str) -> tuple[str, ...]:
    """The key of session `name`. A name that is not a pane's own is refused (ExecRefused): one pane never has two keys."""
    ExecService.session_target(name)
    return _session_pane(ex, name)


@dataclass(frozen=True)
class _Pane:
    """What a terminal session or the pod's display holds since its last Enter, and what the lines a session ran left in its
    shell. A display holds only `typed`."""
    # The unfinished line; None where the keys do not tell it. _ESC: such a session line whose last key was Escape, which the
    # next key may join. _CTRL_A: such a display field whose last key was Ctrl-A. _CTRL_C: that field after a Ctrl-C, which
    # drops a terminal's line and leaves a program's field selected, so the text typed next starts either anew.
    typed: str | None = ""
    env: Env = field(default_factory=dict)             # the variables traced from the lines that passed and ran
    client: str = ""                                   # what opened a shell on another machine; "" for none
    handed: Handed = (None, None)                      # they say where a bulk delete typed after them acts

    def after(self, line: Line, is_self: Callable[[str], bool] | None, front: Callable[[str], bool]) -> _Pane:
        """The session once it ran `line`."""
        return _Pane(self.typed, _next_origins(line, self.env),
                     *_handover(self.client, self.handed, line, self.env, is_self, front))


def _handover(client: str, handed: Handed, line: Line, env: Env, is_self: Callable[[str], bool] | None,
              front: Callable[[str], bool]) -> tuple[str, Handed]:
    """(the client, the lines that handed the pane over) once `line` ran, typed with the variables `env`. A client not in
    front as another line hands the pane over has exited: what that line puts in front under its name is the pod's."""
    if opened := remote_shell(line, is_self):
        return opened, ((line.text, env), None)
    if not shell_changes(line):
        return client, handed
    kept = client if client and front(client) else ""
    return kept, (handed[0] if kept else None, (line.text, env))


_PANES: dict[tuple[str, ...], _Pane] = {}
_PANES_LOCK = threading.Lock()


def _peek(key: tuple[str, ...]) -> _Pane:
    """A copy of what `key` holds. A session this process neither opened nor typed into holds a line nobody knows; the
    display's field, which cannot be read, is taken for empty."""
    with _PANES_LOCK:
        p = _PANES.get(key) or _Pane("" if key[0] == "display" else None)
        return _Pane(p.typed, dict(p.env), p.client, p.handed)


def _put(key: tuple[str, ...], pane: _Pane) -> None:
    with _PANES_LOCK:
        _PANES[key] = pane


def _take(key: tuple[str, ...]) -> _Pane:
    """What `key` holds, leaving only its typed line in place: what the shell holds is unknown while lines run."""
    p = _peek(key)
    _put(key, _Pane(p.typed))
    return p


def opened(ex, name: str) -> None:
    """Session `name` has a new pane, or none any more: it holds nothing."""
    _put(_session_key(ex, name), _Pane())


# What a gui_key key does to the field's text, as `_assemble` input. Delete drops nothing at the end of a line, and Tab and
# Escape leave the field.
_KEY_TEXT = {"return": "\n", "kp_enter": "\n", "linefeed": "\n", "ctrl+m": "\n", "ctrl+j": "\n", "control+m": "\n",
             "control+j": "\n", "backspace": "\b", "tab": "\t", "iso_left_tab": "\t", "shift+tab": "\t", "escape": "\t",
             "delete": "\x04", "kp_delete": "\x04", "ctrl+a": _CTRL_A, "control+a": _CTRL_A,
             "ctrl+c": _CTRL_C, "control+c": _CTRL_C,         # with another modifier it is a terminal's copy, which sends nothing
             "ctrl+k": "", "control+k": "",                  # drops what follows the caret: nothing, or the selection
             "shift+insert": _UNKNOWN, "shift+kp_insert": _UNKNOWN}
_ENTER_KEYS = frozenset({"return", "kp_enter", "linefeed"})                   # with any modifier held
_CARET_KEYS = frozenset(p + k for p in ("", "kp_") for k in ("left", "right", "home", "end", "begin"))
# The keys that bring an earlier line back in a terminal, onto an empty one too.
_RECALL_KEYS = frozenset(p + k for p in ("", "kp_") for k in ("up", "down", "prior", "next", "page_up", "page_down"))
_EDIT_SHORTCUT_KEYS = frozenset({"v", "z", "y", "p", "r", "backspace", "delete", "kp_delete"})   # with ctrl
_SHORTCUT_MODS = frozenset({"ctrl", "control", "alt", "super", "meta", "hyper", "mod1", "mod4"})
_PRINTABLE_KEYS = frozenset({"space", "period", "comma", "slash", "backslash", "colon", "semicolon", "minus", "plus",
                             "equal", "at", "underscore", "numbersign", "dollar", "percent", "ampersand", "asterisk",
                             "parenleft", "parenright", "bracketleft", "bracketright", "braceleft", "braceright", "bar",
                             "apostrophe", "quotedbl", "quoteright", "quoteleft", "grave", "asciitilde", "asciicircum",
                             "less", "greater", "question", "exclam"})
_UNICODE_KEY = re.compile(r"u[0-9a-f]{4,6}")


def _key_text(keys: str) -> str:
    """The `_assemble` input of an xdotool key sequence. A key that types a character is refused: text goes through gui_type,
    where it is checked."""
    out = []
    for combo in keys.lower().split():
        if combo in _KEY_TEXT:
            out.append(_KEY_TEXT[combo])
            continue
        *mods, key = combo.split("+")
        ctrl = any(m in ("ctrl", "control") for m in mods)
        if key in _ENTER_KEYS:
            out.append("\n")
            continue
        if key in _CARET_KEYS or key in _RECALL_KEYS:
            out.append(_CARET if key in _CARET_KEYS else _UNKNOWN)
            continue
        if ctrl and key in _EDIT_SHORTCUT_KEYS:
            out.append(_UNKNOWN)
            continue
        if any(m in _SHORTCUT_MODS for m in mods):
            if re.fullmatch(r"[a-z]", key):              # as a terminal hands it on: a control key, or one after Escape
                code = chr(ord(key) & 0x1f) if ctrl else key
                alt = any(m in ("alt", "meta", "mod1") for m in mods)
                if alt or ctrl:
                    out.append(_SHORTCUT if _may_run(*((_ESC, code) if alt else (code, ""))) else _CARET)
            continue
        if (len(key) == 1 or key in _PRINTABLE_KEYS or _UNICODE_KEY.fullmatch(key)
                or (key.startswith("kp_") and (len(key) == 4 or key in ("kp_decimal", "kp_separator", "kp_add",
                                                                           "kp_subtract", "kp_multiply", "kp_divide",
                                                                           "kp_equal", "kp_space")))):
            raise ToolRefused(f"gui_key {combo!r} types a character: type text with gui_type")
    return "".join(out)


def _may_run(key: str, after: str) -> bool:
    """Whether a shell's line editor may run the typed line at control key `key`, followed by `after`, or put it aside for a
    later prompt: any key not known to edit the line alone, but for a signal, which drops it."""
    # zsh runs the line at `Esc a`, while Escape before no letter is vi's or starts a cursor key's sequence, as `Esc O` does;
    # at Ctrl-D a shell that reads the terminal's own lines is given what was typed
    return after[:1].isalpha() and after[0] != "O" if key == _ESC else key not in _EDIT_KEYS + _SIGNAL_KEYS


def _field_key(cur: str | None, ch: str) -> str | None:
    """The display field after a _CARET, _UNKNOWN, _SHORTCUT, _CTRL_A or _CTRL_C key."""
    if ch != _UNKNOWN and cur == "":
        return ""                                        # nothing typed: a click starts a new line
    if ch in (_CTRL_A, _CTRL_C) and cur == _CTRL_C or ch == _CTRL_C and cur == _CTRL_A:
        return _CTRL_C
    return _CTRL_A if ch == _CTRL_A else None


def _expands_history(cur: str, ch: str) -> bool:
    """Whether `ch` typed after `cur` may start a shell history expansion. Broader than `linecheck.history_designator`, which
    judges a finished line: the key after a `!` is not known yet, so one before a blank counts too."""
    if ch == "^":
        return cur == ""
    if ch != "!":
        return False
    single = double = escaped = False
    for c in cur:
        if escaped:
            escaped = False
        elif c == "\\" and not single:
            escaped = True
        elif c == "'" and not double:
            single = not single
        elif c == '"' and not single:
            double = not double
    return not single and not escaped



def _assemble(pending: str | None, text: str, *, gui: bool,
              keys: bool = False) -> tuple[list[tuple[int, str | None]], str | None]:
    """(completed lines, unfinished line) after typing `text` onto `pending`, None for a line the keys do not tell. A
    completed line comes with the index in `text` of the CR/LF that ends it, or of another key that may run it."""
    # A session's line stays known only through keys that act alike in every shell and locale, however the send is timed.
    # `keys`: the text is gui_key's or gui_click's, where _CARET and its like are no typed characters.
    done: list[tuple[int, str | None]] = []
    cur = None if pending == _ESC else pending
    if pending == _ESC and _may_run(_ESC, text):
        done.append((0, None))
    for i, ch in enumerate(text):
        if not gui and ch in _SIGNAL_KEYS and done:
            key = {"\x03": "Ctrl-C", "\x1a": "Ctrl-Z"}.get(ch, "Ctrl-\\")
            raise ToolRefused(f"{key} after an Enter in the same send: the terminal discards what the shell has not "
                              f"read yet, the lines before it included — send {key} in a session_send of its own")
        if gui and keys and ch in (_CARET, _UNKNOWN, _CTRL_A, _SHORTCUT, _CTRL_C):
            if ch == _SHORTCUT and cur != "":
                done.append((i, None if cur in (_CTRL_A, _CTRL_C) else cur))
            cur = _field_key(cur, ch)
            continue
        if gui and unicodedata.category(ch) == "Cc" and ch not in _GUI_CONTROLS:
            raise ToolRefused(f"control character U+{ord(ch):04X} in typed text: the display has no readable line, "
                              "typed text must be literal — press Return, Tab, Escape and shortcuts with gui_key")
        if gui and cur in (_CTRL_A, _CTRL_C):            # a program's selected field is submitted or left as it is
            cur = None if cur == _CTRL_A or ch in "\r\n\t" else ""
        if ch in "\r\n":
            done.append((i, cur))
            cur = ""
        elif not gui and cur != "" and unicodedata.category(ch) == "Cc" and _may_run(ch, text[i + 1:]):
            done.append((i, cur))
            cur = None
        elif not gui and ch == _ESC and i + 1 == len(text):
            cur = _ESC
        elif cur is None:
            continue
        elif ch in "\b\x7f":
            cur = cur[:-1]
        # the shell drops the key after a Ctrl-C, so the line is known only where none follows
        elif ch == "\x15" or (ch == "\x03" and (gui or text[i + 1:i + 2] in ("", "\r", "\n"))):
            cur = ""
        elif ch == "\x0c" or (gui and ch in "\x04\x1a"):
            continue
        elif gui and ch == "\x17":
            cur = _WORD_RUBOUT.sub("", cur)
        elif gui and ch == "\t":
            cur += ch
        elif unicodedata.category(ch) == "Cc" or (not gui and (not ch.isascii() or _expands_history(cur, ch))):
            cur = None
        else:
            cur += ch
    return done, cur


def _next_origins(line: Line, env: Env) -> Env:
    """The session's variables after it ran `line`: none once the line hands the terminal to another shell or program."""
    return {} if shell_changes(line) else line.env(env).end()


def _read_lines(pane: _Pane, typed: list[tuple[int, str | None]]) -> list[tuple[int, Line | None]]:
    """The completed lines `typed`, each read with the variables the session holds before it: none after a line the keys do
    not tell, which is read off the pane at its Enter."""
    env = pane.env
    out: list[tuple[int, Line | None]] = []
    for end, text in typed:
        line = None if text is None else walk(text, env)
        out.append((end, line))
        env = {} if line is None else _next_origins(line, env)
    return out


def _line_clients(pane: _Pane, done: list[tuple[int, Line | None]], is_self: Callable[[str], bool] | None,
                  front: Callable[[str], bool]) -> list[tuple[str, Handed]]:
    """(the client, the lines that handed the pane over) before each completed line. A line the keys do not tell changes
    neither here: it is followed once it is read off the pane."""
    held = (pane.client, pane.handed)
    out: list[tuple[str, Handed]] = []
    for _, line in done:
        out.append(held)
        if line is not None:
            held = _handover(*held, line, line.before, is_self, front)
    return out


def _line_starts(done: list[tuple[int, Line | None]]) -> list[tuple[str, bool]]:
    """Before each completed line: the lines of the same send that lead to where it starts, each with its newline, and
    whether they start in the pane's directory. After a line that is unknown or hands the terminal over, nothing says so."""
    earlier, known = "", True
    out: list[tuple[str, bool]] = []
    for _, line in done:
        out.append((earlier, known))
        if line is None or shell_changes(line):
            earlier, known = "", False
        else:
            earlier += line.text + "\n"
    return out


def _check_typed(ctx, pane: _Pane, text: str, *, gui: bool,
                 keys: bool = False) -> tuple[list[tuple[int, Line | None]], str | None, list[str]]:
    """Check `text` typed after what `pane` holds: (the completed lines as `_assemble` indexes them, None for one the keys do
    not tell; the unfinished line, to hold once the keys are sent; the `NOTE:`s)."""
    typed, cur = _assemble(pane.typed, text, gui=gui, keys=keys)
    if typed:
        ctx.check_roe()
    done = _read_lines(pane, typed)
    if gui and (stop := next((text[end] for end, line in done if line is None), None)) is not None:
        raise ToolRefused(f"{'the shortcut is' if stop == _SHORTCUT else 'Return'} not sent: a click, a caret key, a "
                          "shortcut or a paste moved the caret or changed the focused field, so its text is unknown, and "
                          "the display has no readable line to check it — start the field over with gui_key "
                          "'ctrl+a ctrl+c' (it drops a terminal's line and leaves a program's field selected, so that "
                          "what is typed next replaces it), type the full text again, then Return (move between form "
                          "fields with Tab, not clicks; pick a menu's item with gui_click)")
    known = [line for _, line in done if line is not None]
    notes: list[str] = []
    shell = on_display(ctx.exec)
    if known and gui:
        passes(ctx, CallText(DISPLAY, walk("\n".join(line.text for line in known)), ctx.scope, shell), DISPLAY.checks)
        for line, (earlier, start) in zip(known, _line_starts(done), strict=True):
            ctx.checking()
            notes.append(check_in_terminal(ctx, DISPLAY, line, shell, earlier=earlier, pane_start=start))
    else:
        last: CallText | None = None
        for i, line in ((i, line) for i, (_, line) in enumerate(done) if line is not None and line.text):
            ctx.checking(i)
            last = CallText(TYPED, line, ctx.scope, shell, outer=last)
            notes.append(passes(ctx, last, TYPED.checks))
    if gui:
        held = cur
        if held in (None, _CTRL_A, _CTRL_C):              # the field is unknown: what this call types, on its own
            held = "".join(c for c in text if unicodedata.category(c) != "Cc")
        if held:
            passes(ctx, CallText(FIELD, walk(held), ctx.scope, shell), FIELD.checks)
    return done, cur, notes


def display_field(ex) -> str | None:
    """What the display's focused field holds, as `_Pane.typed`."""
    return _peek(_display_key(ex)).typed


def hold_field(ex, typed: str | None) -> None:
    """The display's focused field holds `typed`. Only keys that passed the checks of their call move it."""
    _put(_display_key(ex), _Pane(typed))


def display_input(ctx, ex, tool: Literal["type", "key", "click"], arg: str, deliver: Callable[[], str]) -> str:
    """Input to the display's focused field, checked, delivered, then held: the `NOTE:`s and `deliver`'s result. `arg` is the
    text typed, the xdotool names of the keys pressed or the button clicked."""
    # a click moves the caret, and a middle click pastes
    text = arg if tool == "type" else _key_text(arg) if tool == "key" else _UNKNOWN if arg == "middle" else _CARET
    _done, typed, notes = _check_typed(ctx, _Pane(display_field(ex)), text, gui=True, keys=tool != "type")
    ctx.goes_on()
    out = deliver()
    hold_field(ex, typed)
    return "\n".join([n for n in notes if n] + [out])


def _xdo_plain(text: list[str]) -> None:
    """Refuse a type text that is not plain words: what the display would receive cannot be seen."""
    if any(w.startswith(("--file", "--args")) or "$" in w or "`" in w or "%" in w for w in text):
        raise ToolRefused(f"xdotool type text is not plain ({' '.join(text)[:120]}): the display text cannot be "
                          "checked — type it with gui_type instead")


def _xdotool_actions(line: Line) -> list[str]:
    """What xdotool, ydotool and xte in `line` type on the display, in order, as `_assemble` input. Text that cannot be seen
    is refused."""
    out: list[str] = []
    for words in (c.words[tool_word(c.words):] for c in line.runs() or []):
        argv = [unquote(w) for w in words]
        at = next((k for k, w in enumerate(argv) if w.rsplit("/", 1)[-1] in ("xdotool", "ydotool", "xte")), None)
        if at is None:
            continue
        tool, k = argv[at].rsplit("/", 1)[-1], at + 1
        while k < len(argv):
            a = argv[k]
            k += 1
            if a.startswith("--"):
                if a.split("=", 1)[0] in ("--file", "--args") or (k < len(argv) and argv[k - 1] in ("--file", "--args")):
                    raise ToolRefused("xdotool type reads a --file/--args source: the display text cannot be "
                                      "checked — type it with gui_type instead")
                k += 1 if "=" not in a and a in (*_XDO_VALUE_OPTS, "--source", "--pixmap") else 0
                continue
            if a in _XDO_VALUE_OPTS:
                k += 1
                continue
            if tool == "xte":
                flat = " ".join(argv[k - 1:]).replace("\\n", "\n").split()
                j = 0
                while j < len(flat):
                    if flat[j] == "key" and j + 1 < len(flat):
                        out.append(_key_text(flat[j + 1]))
                        j += 2
                    elif flat[j] in ("str", "string") and j + 1 < len(flat):
                        text = []
                        j += 1
                        while j < len(flat) and flat[j] not in ("key", "str", "string") and "\n" not in flat[j]:
                            text.append(flat[j])
                            j += 1
                        _xdo_plain(text)
                        out.append(" ".join(text))
                    else:
                        j += 1
                continue
            if a in ("type", "key", "keydown", "keyup"):
                while k < len(argv) and argv[k].startswith("-"):     # the action's own options come first
                    opt = argv[k]
                    if opt.split("=", 1)[0] in ("--file", "--args", "-f"):
                        raise ToolRefused("xdotool type reads a --file/--args source: the display text cannot be "
                                          "checked — type it with gui_type instead")
                    k += 2 if "=" not in opt and opt in (*_XDO_VALUE_OPTS, "--terminator", "-d") else 1
                rest, k = argv[k:], len(argv)                       # everything after the options is the action's
                if a == "type":
                    _xdo_plain(rest)
                    out.append(" ".join(rest))
                else:
                    out.append("".join(_key_text(x) for x in rest))
    return out


def drive_display(ctx, line: Line, typed: str | None) -> tuple[str | None, str]:
    """(what the display's field, which holds `typed`, holds once `line` ran; the `NOTE:`s). What xdotool and its like type
    is checked as the input of gui_type and gui_key is."""
    notes: list[str] = []
    if actions := _xdotool_actions(line):
        _done, typed, notes = _check_typed(ctx, _Pane(typed), "".join(actions), gui=True, keys=True)
    return typed, "\n".join(n for n in notes if n)


def session_open(ctx, ex, name: str, cwd: str) -> str:
    """A session that is reused keeps only its unfinished line; a new one holds nothing."""
    _take(_session_key(ex, name))
    session, made = ex.session_open(name, cwd=cwd, worker_id=ctx.worker_id)
    if made:
        opened(ex, name)
    return session


def session_send(ctx, ex, name: str, text: str, enter: bool) -> str:
    """Every line the keys spell is checked before any key is sent; one they do not tell is typed, checked as its pane shows
    it, then entered. Keys that run no line, such as a Ctrl-C, are sent outside the testing window too."""
    key = _session_key(ex, name)
    if not text and not enter:                        # the service still refuses a session another worker owns
        ex.session_send(name, "", enter=False, worker_id=ctx.worker_id)
        return "sent"
    before = _peek(key)
    in_front = functools.partial(_remote_pane, ex, name)
    if _assemble(before.typed, keys := text + ("\n" if enter else ""), gui=False)[0]:
        reconguard.check_pane(ctx, before.client, in_front)
    done, cur, notes = _check_typed(ctx, before, keys, gui=False)
    is_self = ctx.scope.is_self if ctx.scope is not None else None
    front = functools.cache(in_front)                 # for the lines the keys spell: the pane as the send finds it
    for i, ((_, line), (client, handed), (earlier, known)) in enumerate(zip(
            done, _line_clients(before, done, is_self, front), _line_starts(done), strict=True)):
        if line is not None and line.text:
            ctx.checking(i)
            notes.append(check_in_terminal(ctx, TYPED, line, session_shell(ex, name, client, handed, first=i == 0),
                                           earlier=earlier, pane_start=known))
    unknown = [i for i, (_, line) in enumerate(done) if line is None]
    ctx.goes_on(next(iter(unknown), None))            # what the lines after an unknown one passed waits for its check
    pane = _take(key)
    pos = 0
    for i, (end, line) in enumerate(done):
        if line is not None:
            pane = pane.after(line, is_self, front)
            continue
        if end > pos:                                 # an unknown line: its keys, the pane checked, its Enter
            ex.session_send(name, text[pos:end], enter=False, worker_id=ctx.worker_id)
        # a refusal of this line leaves it typed, and what the lines before it set stays traced
        _put(key, replace(pane, typed=None if end else before.typed))
        ctx.checking(i)
        note, command = check_pane_line(ctx, session_shell(ex, name, pane.client, pane.handed), pane.env)
        place.check_typed(ctx, replace(command, shell=session_shell(ex, name, pane.client)))
        notes.append(note)                            # its keys may have ended the client: the pane is read again
        pane = pane.after(command.whole, is_self, in_front)
        ctx.goes_on(next((u for u in unknown if u > i), None))
        pos = end                                     # a key that may run the line goes with what follows it
        if text[end:end + 1] in ("", "\r", "\n"):
            ex.session_send(name, "", enter=True, worker_id=ctx.worker_id)
            _put(key, _Pane())
            pos = end + 1
    if pos < len(text) or (enter and pos == len(text)):
        ex.session_send(name, text[pos:], enter=enter, worker_id=ctx.worker_id)
    _put(key, _Pane(cur, pane.env, pane.client, pane.handed))
    return "\n".join([n for n in notes if n] + ["sent"])


def session_close(ctx, ex, name: str) -> str:
    _session_key(ex, name)                            # refuses a name that is not a pane's own before anything closes
    ex.session_close(name, worker_id=ctx.worker_id)
    opened(ex, name)
    return "closed"


_ORDER_TAILS: dict[tuple[str, ...], asyncio.Future] = {}      # per display/session: the last queued call's completion


@contextlib.asynccontextmanager
async def in_order(order: Order | None, ex, arguments: dict[str, Any]) -> AsyncIterator[None]:
    """Runs the body once every call that arrived before it on the same session or display has ended. A tool with no `order`
    and a wait on anything but a pane run at once."""
    if order is None or (order == "pane" and arguments.get("kind") != "pane"):
        yield
        return
    # the name is not checked here: the tool itself refuses one that is not a pane's own
    key = (_display_key(ex) if order == "display"
           else _session_pane(ex, str(arguments.get("target" if order == "pane" else "name", ""))))
    prev = _ORDER_TAILS.get(key)
    done: asyncio.Future = asyncio.get_running_loop().create_future()
    _ORDER_TAILS[key] = done                     # taken on arrival, before any await: arrival order is the queue
    entered = False

    def release(_: object = None) -> None:
        if not done.done():
            done.set_result(None)
        if _ORDER_TAILS.get(key) is done:
            del _ORDER_TAILS[key]

    try:
        if prev is not None:
            await asyncio.shield(prev)
        entered = True
        yield
    finally:
        if entered or prev is None or prev.done():
            release()
        else:
            prev.add_done_callback(release)      # a waiter cancelled in line keeps its place until its predecessor ends
