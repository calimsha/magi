"""What the linecheck scope tests share."""
import pytest
from fixtures.worker import refused_text

from magi.exec.extract.walk import walk
from magi.mcp import noiseguard, panes
from magi.mcp.calltext import CallText, Kind, on_display
from magi.mcp.linecheck import EXEC, check_exec_line, check_pane_line, passes, roe, session_shell


def refused_with(result, *needles):
    """`result` is a refusal that names each of `needles`."""
    text = refused_text(result)
    assert all(n in text for n in needles), text


def passed(ctx, line: str, kind: Kind = EXEC) -> str:
    """The `NOTE:`s of `line`, a text of `kind`, once it passed the checks of the text alone: neither the testing window nor
    the files it runs are asked. ToolRefused where one refuses it."""
    return passes(ctx, CallText(kind, walk(line), ctx.scope, on_display(ctx.exec)), [c for c in kind.checks if c is not roe])


def exec_line(ctx, pod, line: str, cwd: str = "/workspace") -> str:
    """The `NOTE:`s of `line` given to exec in the directory `cwd` of `pod`; ToolRefused where a check refuses it."""
    return check_exec_line(ctx, pod, walk(line), cwd)


def sent(ctx, pod, text: str) -> str:
    """The `NOTE:`s and "sent" of `text`, ended by an Enter, sent to a session of `pod` that was just opened; ToolRefused
    where a check refuses one of its lines."""
    panes.opened(pod, "s")
    return panes.session_send(ctx, pod, "s", text, True)


def pane_line(ctx, pod) -> tuple[str, str]:
    """(the `NOTE:`s, the command) of the line session "s" of `pod`, whose shell holds no variable, shows at its Enter."""
    note, line = check_pane_line(ctx, session_shell(pod, "s", ""), {})
    return note, line.whole.text


@pytest.fixture
def no_bursts(monkeypatch):
    """No line is a burst: a loop over a file or a password list is one, and the noise guard would refuse it before its files
    are checked."""
    monkeypatch.setattr(noiseguard, "read", lambda *_: None)
