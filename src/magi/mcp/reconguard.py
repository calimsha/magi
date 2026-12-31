"""The recon guard: while `roe.depth` is `recon`, no line a worker types reaches a target but by a tool whose row says how it
only looks (`specs.Look`). docs/architecture/worker-tools.md (The recon guard) tells how a target is asked instead.

It is asked before the guards that open gates, so a text it refuses opens none. It refuses:
- a program given a destination of the scope, or one that may be given one (`_may`), and the shell's own connection
  (`/dev/tcp`);
- a source that opens a connection or starts another program (`_CODE`), and a program that comes down a pipe. A destination
  named in a source is not one given. A program whose source is not read (`_unread`) is asked as any other.

A destination of the pod itself or of the harness's own (`_outside`) is none of the scope. A text that nothing runs, such as a
target list, is not read: the line that feeds it to a tool is."""
from __future__ import annotations

import ipaddress
import posixpath
import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from typing import TYPE_CHECKING

from magi.addresses import address_key
from magi.exec.checks import LEFT
from magi.exec.extract.assembly import Contact, Found, found
from magi.exec.extract.hosts import DEV_TCP, local_file
from magi.exec.extract.resolve import Program, language, program, row, slots, stdin_of
from magi.exec.extract.shell import literal_text, readable
from magi.exec.extract.specs import Look, Row, rows
from magi.exec.extract.tables import BUILTINS, KEYWORDS, KNOWN_TLDS, NETWORK, Reader
from magi.exec.extract.trace import word_values
from magi.exec.extract.walk import Invoked, Line, Text
from magi.exec.scope import ScopeCheck, implicit
from magi.state import picks as PK

from .refusal import ToolRefused

if TYPE_CHECKING:
    from .calltext import CallText

# A source that opens a connection or starts another program, in the languages an interpreter of the rows runs.
_CODE = re.compile(r"""
    \b(?:import|from|require(?:_once)?|use)\b[^\n;]*?(?<![\w.])(?:socket|ssl|requests|httpx|aiohttp|urllib[23]
        |urllib\.request|urllib\s+import\s[^\n]*request|http\.client|httplib2?|pycurl|ftplib|smtplib|imaplib|poplib|telnetlib
        |xmlrpc|paramiko|asyncssh|scapy|impacket|ldap3|websockets?|selenium|playwright|puppeteer|dns|boto3|pexpect|pty
        |axios|node-fetch|undici|got|open-uri|open3|LWP|WWW|IO::Socket|Net::\w+|HTTP::Tiny)\b
    |\b(?:require\s*\(|from|import)\s*['"](?:node:)?(?:https?2?|net|tls|dgram|dns)(?:/promises)?['"]
    |\b(?:__import__|importlib|subprocess|child_process|net/http|os/exec|sys/socket\.h|netdb\.h|java\.net|XMLHttpRequest
        |ProcessBuilder|getRuntime|TCPSocket|UDPSocket|Open3|WebClient|TcpClient|HttpClient|Start-Process
        |Invoke-(?:WebRequest|RestMethod|Expression|Command)|iwr|irm|iex)\b
    |\b(?:os\.(?:popen|exec\w+|spawn\w+|posix_spawn\w*|startfile)|asyncio\.(?:open_connection|create_subprocess_\w+)
        |net\.(?:Dial|Lookup|connect)|Bun\.(?:spawn|connect|\$)|Deno\.(?:Command|run|connect)|IO\.popen)
    |\b(?:system|popen|shell_exec|passthru|proc_open|pcntl_exec|exec[vl]p?e?|fetch|urlopen|[pf]+sockopen|curl_init
        |stream_socket_client|gethostby\w+|getaddrinfo|create_connection)\s*\(
    |\b(?:system|exec|qx)\s*['"{/]|file_get_contents\s*\(\s*['"]https?:|/inet[46]?/(?:tcp|udp)/|\|\s*getline
    |\bprintf?\b[^\n;}|]*\|&?\s*"
""", re.VERBOSE)
_LIST = re.compile(r"(?:(?<=[\w+]=)|(?<=\())\(")         # what opens a list of words that are no command

_QUOTED = re.compile(r'"[^"@]*"')                        # a word that stays one word whatever it expands to
_OTHER_FD = re.compile(r"(?:^|[\s;&|()])0*[1-9]\d*<\s*$")        # what stands before the file a descriptor but stdin reads


@dataclass(frozen=True)
class Ruling:
    """Why a text is refused, '' where it passes."""
    refusal: str = ""

    @property
    def refused(self) -> bool:
        return bool(self.refusal)


def _outside(scope: ScopeCheck | None, tok: str, net: ipaddress.IPv4Network | ipaddress.IPv6Network | None) -> bool:
    """Whether destination `tok` (`net` None for a name) is the pod's own, or a name outside the scope that the harness lets a
    line reach (a package index). An address of `pod.extra_allow` is neither: a range may hold a target."""
    if net is not None or scope is None or implicit(tok, net):
        return implicit(tok, net) or scope is not None and scope.is_self(tok)
    return (of := scope.classify(tok)) == "tooling" or of == "unknown" and tok in scope.advisory


def _asked(scope: ScopeCheck | None, c: Contact) -> bool:
    """Whether contact `c` reaches, or may reach, a destination the depth holds."""
    return c.unread or any(not _outside(scope, tok, net) for tok, net in (*c.ips, *((h, None) for h in c.hosts)))


def _local(r: Row) -> bool:
    """Whether the tool of row `r` contacts nothing and runs nothing, whatever its words."""
    return not (NETWORK.intersection(r.names) or language(r.names[0]) or r.stdin == "list" or r.under("online-guesser")
                or any(s.kind in ("argv", "line", "program") or (s.role or "").startswith("run-") for s in r.slots()))


def _listed(part: Text) -> set[int]:
    """The commands of `part`, by their index, whose words the shell takes as data: an array's elements (`H=(a b)`), a
    `case`'s patterns and an arithmetic command's (`((i++))`)."""
    text, lists, opened = part.text, list[tuple[int, int]](), list[int]()
    for t in part.tokens:
        if t.kind == "op" and t.text == "(":
            opened.append(t.span[0])
        elif t.kind == "op" and t.text == ")" and opened and _LIST.match(text, at := opened.pop()) and (
                text[at - 1] == "=" or text[t.span[1]:t.span[1] + 1] == ")"):      # `((a) | b)` is two subshells
            lists.append((at, t.span[0]))
    lists.sort(reverse=True)
    out, pattern, end = set[int](), list[int](), 0
    for c in part.commands:
        while lists and lists[-1][0] < c.span[0]:
            end = max(end, lists.pop()[1])
        if c.span[0] < end or c.joiner == "(" and len(c.words) == 1 and c.argv[0].endswith("+="):
            out.add(c.index)
        pattern = [*pattern, c.index] if c.inside[-1:] == ("case",) and c.joiner in ("|", ")") else []
        if c.joiner == ")":
            out.update(pattern)
    return out


def _unread(line: Line, i: Invoked, ran: Program | None, at: str) -> bool:
    """Whether nobody reads the source of `ran`, the program interpreter `i` runs: a module, a class, compiled code, or a script
    that the line, which starts in `at`, does not spell or that lies outside the workspace and /tmp (the image's own)."""
    if ran is None or ran.how in ("line", "program"):
        return ran is None
    file = i.args[ran.at][ran.offset:] if ran.how == "file" else next((r.target for r in i.command.redirections if r.op == "<"), "")
    path = posixpath.join("/workspace", line.of(line.texts[i.text].text).where(at=at)(i.command.span[0]), file)
    return ran.runs == "binary" or bool(file) and not (
        readable(path) and posixpath.normpath(path).startswith(("/workspace/", "/tmp/")))


def _lists(i: Invoked) -> bool:
    """Whether `i` is given a file of targets or of options, by a slot for one or by a host's that takes a file too."""
    return any(s.kind == "file" and s.role in ("list", "config") or s.kind in ("host", "url") and s.role == "list" and any(
        (v == "-" or "/" in v or local_file(v)) and ":" not in v and address_key(v.partition("/")[0]) is None
        for v in word_values(a.value or "", i.env()) or ()) for a in slots(i.invocation.name, i.args) if (s := a.slot))


def _may(i: Invoked, piped: bool, written: list[str], fed: set[tuple[int, int]]) -> str:
    """How program `i` may be given a destination that its line does not spell; '' for none. `piped`: it reads a pipe;
    `written`: its arguments as the line writes them; `fed`: what `_fed` gives."""
    name, network = i.invocation.name, i.invocation.name in NETWORK
    piped = piped or any(r.op.startswith("<") for r in i.command.redirections)
    if network and (piped and stdin_of(name, i.args) == "list" or _lists(i)):
        return "a file or a pipe of targets"
    if (i.text, i.command.index) in fed:
        return "the items a runner reads"
    words = [written[a.words[-1]] for a in slots(name, i.args) if a.slot is None or a.slot.kind in ("host", "url")] if network else written
    return next((f"{w}, whose value the line does not show" for w in words if not literal_text(w) and not word_values(w, i.env())), "")


def _fed(line: Line) -> set[tuple[int, int]]:
    """The commands of `line` that a runner runs for each item of a list, on its stdin or in a file, and those in the texts
    these hold."""
    out = {(i.text, i.command.index) for i in line.invocations()
           if i.classed("fan-out") and (stdin_of(i.invocation.name, i.args) == "list" or _lists(i))}
    for k, held in enumerate(line.texts):
        if held.by in out and held.read is not None:
            out |= {(k, c.index) for c in held.read.commands}
    return out


def _more(look: Look, i: Invoked, piped: bool, written: list[str], by: list[Invoked], text: str) -> str:
    """What makes program `i` do more than `look`, or leaves unread what it does; '' for nothing. `piped`, `written`: as for
    `_may`; `by`: the programs that run it; `text`: the one its command stands in."""
    if (p := next((c.invocation.name for c in by if c.invocation.name in NETWORK), "")):
        return f"{p} runs it"
    for w in written:                                    # an expansion is one word that is no option of its own
        one = r"-?[^\s{]+" if w[0] == "-" else r"(?s)[^-].*" if _QUOTED.fullmatch(w) else r"[^\s{-][^\s{]*"
        if not literal_text(w) and not all(re.fullmatch(one, v) for v in word_values(w, i.env()) or ("",)):
            return f"{w} is no one word the line shows"
    args = slots(i.invocation.name, i.args)
    for a in args:
        rx = look.values.get(a.option)
        if a.option not in look.options and (rx is None or not all(
                rx.compiled().fullmatch(v) for v in word_values(a.value or "", i.env()) or ("",))):
            secret = a.slot is not None and a.slot.kind == "credential"
            return f"{a.option if secret else written[a.words[0]][:60]} is none of its options that only look"
    if look.needs and all(a.option != look.needs for a in args):
        return f"{look.needs} is not given"
    fed = [r.op == "<" and r.target == "/dev/null" and not _OTHER_FD.search(text[:r.span[0]])
           for r in i.command.redirections if r.op.startswith("<")]
    return "it sends what it reads, and </dev/null is not its input" if look.empty and (piped or not fed or not all(fed)) else ""


def _command(line: Line, i: Invoked, reaches: str | None, fed: set[tuple[int, int]], scope: ScopeCheck | None, at: str,
             by: list[Invoked]) -> str:
    """Why program `i` is refused; '' where it passes. `reaches`: None where its command contacts nothing the depth holds,
    else what of it no look may ask, '' for nothing; `by`: the programs that run it."""
    name, r, ran = i.invocation.name, row(i.invocation.name), program(i.invocation.name, i.args)
    code, network = language(name), name in NETWORK
    if r is not None and (i.classed("printer") or i.classed("filter") or _local(r) or not code and not network and any(
            g.where == "here" and g.shell != "none" for g in i.invocation.lines)):       # what its line runs is asked itself
        return ""
    if (piped := i.command.index in line.prints.feeds(i.text).values()) and ran is not None and ran.how == "stdin":
        return f"{name}: its program comes down a pipe, unread"
    first = len(i.command.words) - len(i.words)
    written = [w.text for w in i.command.words[first + i.invocation.word + 1:first + i.invocation.end]]
    if (r is None or network or code and _unread(line, i, ran, at)) and (how := _may(i, piped, written, fed)):
        return f"{name} may be given a destination of the scope: {how}"
    if code:
        if ran is not None and ran.how in ("line", "program"):
            del written[ran.at]
        reaches = "" if any(_asked(scope, c) for c in found(
            line.of(" ".join(["x", *written])), Reader.EXEC, i.env(), KNOWN_TLDS).contacts) else None
    if reaches is None:
        return ""
    why = reaches or _more(r.looks, i, piped, written, by, line.texts[i.text].text) if r is not None and r.looks else None
    return "" if why == "" else f"{name} is given a destination of the scope" + (f", and {why}" if why else "")


def _refused(line: Line, reader: Reader, named: Found, scope: ScopeCheck | None, at: str, asks: Callable[[str], bool]) -> Iterator[str]:
    """Why each part of `line` the depth does not admit is refused. `asks`: whether a look may ask a destination."""
    sources = [line.text] if reader is Reader.PROGRAM else [t.text for t in line.texts if t.program] + [
        " ".join(i.args) for i in line.invocations() if language(name := i.invocation.name) and not i.classed("filter")
        and not program(name, i.args)]                   # no slot says which of its words is a program (awk)
    if m := next((m for s in sources if (m := _CODE.search(s))), None):
        yield f"a program that opens its own connection or starts another program ({' '.join(m.group().split())[:60]})"
    if reader is Reader.PROGRAM:
        return
    reached = dict[tuple[int, int | None], str]()
    for c in named.contacts:
        if _asked(scope, c):
            other = next((t for t in (*(t for t, _net in c.ips), *c.hosts) if not asks(t)), "")
            reached[c.text, c.command] = reached.get((c.text, c.command)) or (
                "one the line does not spell" if c.unread else other and f"{other} is not the host the operator picked for you")
    for text, k in reached:
        if k is not None and (m := DEV_TCP.search((part := line.part(text)).text[slice(*part.commands[k].span)])):
            yield f"{m.group()} is the shell's own connection"
    own = BUILTINS | KEYWORDS | {n for t in line.texts if t.read is not None for n, _end in t.read.heads()}
    listed = {(k, n) for k, t in enumerate(line.texts) if t.read is not None for n in _listed(t.read)}
    fed, chain = _fed(line), list[Invoked]()
    for i in (*line.invocations(), None):
        if i is None or i.invocation.parent is None:     # the chain before it is whole
            parents = {c.invocation.parent for c in chain}
            for k, c in enumerate(chain):
                if (key := (c.text, c.command.index)) not in listed and c.invocation.name not in own and (
                        k not in parents or c.classed("elsewhere")) and (why := _command(line, c, reached.get(key), fed, scope, at, chain[:k])):
                    yield why
            chain = []
        if i is not None:
            chain.append(i)


def read(ctx, text: CallText) -> list[str] | None:
    """Why each part of `text` is refused; None where the depth is not recon."""
    if not ctx.recon:
        return None
    asks = lambda host: not (ctx.settles and ctx.scope_item) or PK.its_own(ctx.store, ctx.scope_item, host)
    return list(dict.fromkeys(_refused(text.line, text.kind.reader, text.named, ctx.scope, text.at, asks)))


def decided(ctx, got: list[str] | None) -> Ruling:
    """The refusal of what `read` gave: its first five parts, how a target is asked and what may be typed at one."""
    looks = ", ".join(f"`{r.looks.form}`" for r in rows() if r.looks)
    return Ruling(ctx.by_rule(
        "roe.depth", f"refused: roe.depth is recon, so a typed command only looks at a target: {'; '.join(got[:5])}. A scout asks a host "
                     "with request, a resolver with lookup, a published check with run_check; file shares wait for testing (int-smb). "
                     f"Typed at a host, with options that only look: {looks}. A line that reads files runs. {LEFT}; only he sets roe.depth.") if got else "")


def check_pane(ctx, client: str, front: Callable[[str], bool]) -> None:
    """Refuse, under recon, a line typed while `client`, with which an earlier line opened a shell on another machine, is
    still in front of its session (`front`): what looks here acts there."""
    if client and ctx.recon and front(client):
        raise ToolRefused(ctx.by_rule("roe.depth", f"refused: roe.depth is recon, and this session's shell is another machine's ({client}), "
                                      "where every line reaches it: close it with session_close. The operator alone sets roe.depth to testing."))


def record(_ctx, ruling: Ruling) -> str:
    """The refusal: the guard writes nothing."""
    return ruling.refusal
