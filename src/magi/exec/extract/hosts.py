"""The hosts a tool's arguments name, read by the slots of its row (`slot_hosts`), those of URLs (`url_hosts`) and of
traced values (`traced_hosts`), and the patterns of an address, a name and a program's string literal (`STRING_LIT`)."""
from __future__ import annotations

import re
from collections.abc import Iterator, Sequence
from functools import cache

from magi.addresses import NUMERIC_V4, host_text, hostname, literal, network, networks
from magi.exec.extract.arguments import Arg, Exact, arguments, placed, spelled
from magi.exec.extract.resolve import _under, operand_slot, row, slots
from magi.exec.extract.shell import (
    EXPANSION,
    VAR_REF,
    expansion_end,
)
from magi.exec.extract.specs import Grammar, Slot, by_name, rows
from magi.exec.extract.tables import (
    CC_TLDS,
    FILE_EXT,
    NET_TOOLS,
    NETWORK_SCHEMES,
    NON_NETWORK_SCHEMES,
)
from magi.exec.extract.trace import RANGE, braces

# A dotted quad and the `/N` after it, a prefix length or a netmask (`10.0.0.0/24`, `10.0.0.0/255.255.255.0`).
_MASK_OCTET = r"(?:255|254|252|248|240|224|192|128|0)"
_NETMASK = rf"(?:255\.255\.255\.{_MASK_OCTET}|255\.255\.{_MASK_OCTET}\.0|255\.{_MASK_OCTET}\.0\.0|{_MASK_OCTET}\.0\.0\.0)"
IPV4 = re.compile(rf"(?<![\w.])((?:\d{{1,3}}\.){{3}}\d{{1,3}})(?:/({_NETMASK}|3[0-2]|[0-2]?\d))?(?![\w.])")
# A UNC path's host (`//host/share`, `\\host\share`, `//$H/c$`); a URL's `scheme://` is `URL_HOST`'s. In a slot of the
# form `unc` it is a host whatever its shape, anywhere else only a dotted name under a plausible TLD.
UNC_HOST = re.compile(r"(?<![\w/\\:])(?://|\\\\)([a-z0-9$][^\s/\\:\"'`;|&()<>]*)(?=[/\\:\s\"'`;|&)]|$)", re.IGNORECASE)
# A URL host ends at `;`, `,`, `&`, `|` or a backslash (`\r\n` in printf text); `$`, backticks and `(` stay in it, so an
# expanded host is one token. Its userinfo runs to the `@`, past a `?` or `#`: one parser's reading of `http://a#@b/`.
_URL_SCHEME = r"\b(?P<scheme>[a-z][a-z0-9+.-]*)://"
_URL_HOST_TEXT = r"(?P<host>\[[^\s/\]]+\]|[^\s/:?#\[\];,&|\\]+)"
URL_HOST = re.compile(_URL_SCHEME + r"(?:[^\s/@]+@)?" + _URL_HOST_TEXT, re.IGNORECASE)
# The same URL with its userinfo ended before the `?` or `#` that ends the authority: the host curl and wget reach
# (`http://a#@b/`, `http://a?@b/`: `a`).
_URL_AUTHORITY_HOST = re.compile(_URL_SCHEME + r"(?:[^\s/@?#]+@)?" + _URL_HOST_TEXT, re.IGNORECASE)
_SCHEME = re.compile(r"([a-z][a-z0-9+.-]*)://", re.IGNORECASE)
# One name-shaped piece glued on after a cut URL host (`;id`, `,b.example`, `\.b.example`; `;a;b.example` is two).
_URL_CUT_PIECE = re.compile(r"[;,&|\\]+([\w.-]*)")
# A URL host with text glued on: the name it starts with (group 1: the characters a host name holds) and the tail
# that opens at the first character none holds (group 2).
_HOST_GLUED = re.compile(r"([\w.-]+)([^\w.-].*)", re.DOTALL)
# Where a reader that is no URL parser ends a URL's host: the `)` that closes a substitution or a parenthesis, a
# redirection's `<` or `>`, a quote or a backtick that closes a string or a substitution.
_HOST_CLOSERS = ")<>\"'`"
# What the shell expands into more text of a word: a brace or a glob (`http://h.test{,.x}`, `http://h.test*`).
_EXPANDS = frozenset("{*?[")
# A URL's host with a list in braces, which a shell expands, and curl by itself inside quotes too (`http://{a,b}.h.test`).
_BRACED_HOST = re.compile(rf"[\w.-]*(?:\{{(?:{RANGE}|[\w.-]*(?:,[\w.-]*)+)\}}[\w.-]*)+")
# A name followed by `@` is the local part of an email address (`probe.test@acme.com`), never a host. One after a colon
# is a field of something else, but in a `Host:` header written with no blank.
HOSTNAME = re.compile(r"(?:(?<![\w./@:-])|(?<=(?<![\w-])host:)|(?<=\\[rn]host:))((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62})(?![\w@-])", re.IGNORECASE)
# A word carrying URL escapes (`%3A%2F%2F`): its decoded text names destinations too.
ENCODED = re.compile(r"[^\s'\"`]*%[0-9A-Fa-f]{2}[^\s'\"`]*")
# bash/zsh builtin network redirects: /dev/tcp/<host>/<port>, /dev/udp/<host>/<port> (any quoting —
# the path is scanned in the raw command).
DEV_TCP = re.compile(r"/dev/(?:tcp|udp)/([^\s;/\"'`|&<>]+?)(?:/[0-9]+)?(?=[\s;/\"'`|&<>]|$)", re.IGNORECASE)
# A single-label host name in a tool's host position: letters and digits/hyphens, at least one letter
# (a pure number is a port).
_WORD_HOST = re.compile(r"[a-z0-9-]*[a-z][a-z0-9-]*", re.IGNORECASE)
# A dotted host name in a tool's host position: DNS-shaped labels, the last one starting with a letter.
_DOTTED_HOST = re.compile(r"(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z][a-z0-9-]{1,62}", re.IGNORECASE)
# What ends a URL or `/dev/tcp` host outside its substitutions (`expansion_host`).
_HOST_END = re.compile(r"[\s/:?#\[\];,&|\\\"'<>)]")
_HOST_WINDOW = 1024     # the most of a URL or `/dev/tcp` host `expansion_host` reads
# What ends a host in a value or an operand: an operator character, which a word holds only quoted.
SEP = re.compile(r"[;|&<>()]")
# A colon that separates the fields of a value of the form `field`: none inside a bracketed IPv6 address.
_FIELD_COLON = re.compile(r":(?![^\[]*\])")
# The tools whose arguments name hosts by their row's slots (`slot_hosts`): each with a slot of kind `host` or `url`
# or of a host form or pattern, and each read by its flags, whose every operand is read for an address's shape.
SLOTTED = NET_TOOLS | frozenset(
    n for r in rows() for n in r.names if any(s.kind in ("host", "url") or s.forms or s.host for s in r.slots()))
# A word the lexer reads as itself, whatever stands beside it: no blank, quote, escape, expansion, glob or operator.
PLAIN_WORD = re.compile(r"[\w./:@%=,~+-]+")


def _named_host(token: str) -> bool:
    """Whether `token` is a dotted host name. One whose last label is a file extension (`out.txt`) is a file, unless
    that label is a country code too (`acme.pl`, `x.so`)."""
    tld = token.rsplit(".", 1)[-1].lower()
    return bool(_DOTTED_HOST.fullmatch(token)) and (tld not in FILE_EXT or tld in CC_TLDS)


# The tools whose operand is a local path unless it names a host before a colon (`scp x.sh u@h:/tmp/`): a slot of the
# form `remote` alone (sftp's is a host with or without one).
PATH_OPERAND_TOOLS = frozenset(n for r in rows() for n in r.names
                               if any("remote" in s.forms and "bare" not in s.forms for s in r.operands))


def local_file(word: str) -> bool:
    """Whether `word`, an operand of a `PATH_OPERAND_TOOLS` tool or a value traced there, is a local file's name: it
    holds no colon and ends in a file extension, a country code's included (`x.sh`, `$F.pl`)."""
    w = hostname(word)
    return ":" not in w and "." in w and w.rsplit(".", 1)[-1] in FILE_EXT


def _colon_alt4(token: str) -> str:
    """The first segment of colon-joined `token` that spells an IPv4 address otherwise than as its dotted quad (socat's
    `TCP:168430179:80`, curl's `--resolve host:port:168430179`), as written; "" where none does. Loopback is none."""
    return next((s for s in (seg.strip("[]") for seg in token.split(":"))
                 if (a := literal(s)) is not None and str(a) != s and not a.is_loopback), "")


def hosts_after_at(text: str) -> list[str]:
    """The host after the last `@` of `text` (a target spec, `via user@host`), as `_host_text` reads it."""
    host = _host_text(_after_at(text, path_ends=False))
    return [host] if host else []


def _host_text(text: str) -> str:
    """Host candidate `text` as names compare (`hostname`: no case, no trailing dot of an absolute name); holding a
    variable, as written but its trailing quotes and punctuation (`$H.`), for the assembly to trace."""
    return re.sub(r"[\"'.,;|&<>)\]]+$", "", text) if VAR_REF.search(text) else hostname(text)


def consumed_host(value: str) -> list[str]:
    """The host of a value whose option's row does not say where one stands: a dotted name's (`proxy.evil.top:3128`)
    whose last label is no file extension, a country code's included (`-i key.pl`). A value with an `@` names none."""
    v = hostname(SEP.split(value)[0])
    head = re.split(r"[/:?#]", v, maxsplit=1)[0]
    named = _named_host(head) and head.rsplit(".", 1)[-1] not in FILE_EXT
    return [head] if "@" not in v and named else []


def _after_at(t: str, *, path_ends: bool = True) -> str:
    """`t` without its `user@` prefix. `path_ends`: an `@` inside a path or query ends none (`$B/x?email=a@acme.com`);
    else the last `@` does wherever it stands (a target spec's `domain/user:pw@host`)."""
    end = re.search(r"[/?#]", t) if path_ends else None
    i = t.rfind("@", 0, end.start() if end else len(t))
    return t[i + 1:]


def _list_hosts(value: str) -> list[str]:
    """The hosts a host option's value names (`hosts_of`): each of a comma-separated list (`ssh -J a,b`, `traceroute -g
    gw1,gw2`); a URL is one."""
    v = SEP.split(value)[0]
    return [h for part in ([v] if "://" in v else v.split(",")) for h in hosts_of(part)]


def _field_hosts(fields: dict[str, tuple[int, ...]], value: str) -> list[str]:
    """The hosts a value of `:`-separated fields names: those `fields` gives its first field, an address type
    (`TCP:h:80`), else those under "" for any; a comma list may go on from the last (curl's `--resolve h:443:a,b`)."""
    first, *rest = SEP.split(value)[0].split(",")
    parts = _FIELD_COLON.split(first)
    if len(parts) < 3 - (parts[0].lower() in fields) or "/" in parts[-1]:
        return []                 # too few fields, or a socket's path (`ssh -L 8080:/run/app.sock`)
    picks = fields.get(parts[0].lower(), fields.get("", ()))
    named = [parts[k] for k in picks if -len(parts) <= k < len(parts)] + (rest if len(parts) - 1 in picks else [])
    return [h for text in named if (h := text.strip("+[]"))]


def traced_hosts(name: str, arg: Arg | None, words: list[str]) -> Iterator[str]:
    """The hosts `words`, a value traced to argument `arg` of command `name`, name: an option's by its fields, as the
    row reads it (`R="--resolve h:443:a"; curl $R`), any other word's, a local file's none (`scp $F h:/tmp/`)."""
    path = name in PATH_OPERAND_TOOLS and arg is not None and arg.index >= 0 and ":" not in (arg.value or "")
    fields = {a.words[-1]: _field_hosts(a.slot.fields, a.value) for a in slots(name, words)
              if a.index < 0 and a.value and a.slot is not None and "field" in a.slot.forms}
    for k, w in enumerate(words):
        yield from fields[k] if k in fields else () if path and local_file(w) else hosts_of(w)


# A URL whose host and port are written out, or each as variables: its scheme, its host, its port.
_PLAIN_URL = re.compile(r"(?:([a-z]+)://(?:[^\s/@?#]*@)?)?((?:[\w.-]|\$\w|\$\{\w+\})+|\[[\da-f:.]+\])"
                        r"(?::(\d+|\$\w+|\$\{\w+\}))?(?:[/?#].*)?", re.IGNORECASE | re.DOTALL)


def pinned(name: str, args: Sequence[Arg]) -> dict[int, str]:
    """{word: the host it names to which tool `name`, given `args`, does not connect, since an option of the line gives
    another address for it (`specs.Pin`)}: the word of a URL every entry that fits it moves, and those of its entries. Names
    compare without their case, and one with a trailing dot is another name."""
    tool, same = row(name), lambda text: text if VAR_REF.search(text) else text.lower()
    entries = [] if tool is None else [
               (a.words[-1], p, [same(f) for f in _FIELD_COLON.split(a.value.removeprefix("-"))] + [""])
               for p in tool.pins if _under(tool, p.when, list(args), None)
               for a in args if a.option == p.option and a.slot is not None and a.value]
    out: dict[int, str] = {}
    for a in args if entries else ():
        if a.slot is None or a.slot.kind != "url" or (m := _PLAIN_URL.fullmatch(a.value or "")) is None:
            continue
        host, scheme = same(m[2]), (m[1] or "").lower()
        fits = [(word, f[p.to]) for word, p, f in entries
                if len(f) > p.to and f[p.host] in (host, p.any) and f[p.port] in (m[3] or p.ports.get(scheme), p.any)]
        if fits and all(_host_text(to) not in ("", _host_text(host)) for _word, to in fits):
            moved = (a.words[-1], *(w for w, _to in fits), *(w for w, p, f in entries if f[p.host] == host))
            out |= dict.fromkeys(moved, _host_text(host))
    return out


def expansion_host(text: str, start: int, end: int, closers: frozenset[int]) -> str:
    """The URL or `/dev/tcp` host at `start` of `text` with its substitutions whole (`http://$(cat h.txt)/x`).
    `closers`: where a backtick closes one. A substitution still open after `_HOST_WINDOW` characters is cut there."""
    window = text[start:min(end, start + _HOST_WINDOW)]
    i = 0
    while i < len(window):
        if start + i in closers or _HOST_END.match(window, i):
            break
        i = expansion_end(window, i) if EXPANSION.match(window, i) else i + 1
    return window[:i]


def _shaped(t: str, word_host: bool, url_tool: bool, remote_spec: bool, any_shape: bool, server: bool,
            command: bool) -> list[str]:
    """The host candidates operand `t` names by its shape: an address in any encoding, else what the flags, read off its
    slot (`_operand_hosts`), let count."""
    cand = hostname(_after_at(t))
    if NUMERIC_V4.fullmatch(cand) or networks(cand):
        return [cand]
    if "[" in cand and "]" in cand:                  # TCP6:[2001:db8::1]:80
        inner = cand[cand.index("[") + 1:cand.rindex("]")]
        if ":" in inner and literal(inner) is not None:
            return [inner]
    if ":" in cand and not cand.startswith(("/", "-")):
        seg = _colon_alt4(cand)
        if seg:                                       # TCP:168430179:80 — the alt-encoded middle
            return [seg]
        if remote_spec and cand.split(":", 1)[0]:     # scp/rsync host:path — the part before the colon
            return [cand.split(":", 1)[0]]
    if url_tool and "://" not in t:
        head = re.split(r"[/:?#]", cand, maxsplit=1)[0]
        return [head] if _named_host(head) or literal(head) is not None or (any_shape and _WORD_HOST.fullmatch(head)) else []
    if url_tool and (m := URL_HOST.match(t)) is not None and _network_scheme(m.group("scheme")) \
            and not _network_scheme(m.group("scheme"), named=True):
        return [m.group("host")]                      # curl myapp://h/: a scheme only the tool's own URL reads
    if word_host and (_WORD_HOST.fullmatch(cand) or _named_host(cand)):
        return [cand]                                 # nc jump 4444, ssh user@jump.top, nmap a.htb b.htb
    if server and (_named_host(cand) or command and _WORD_HOST.fullmatch(cand)):
        return [cand]                                 # nslookup x ns1.evil.top, host x ns1: the server it asks
    return []


_NO_SLOT = Slot(kind="setting")    # an operand no slot of its row takes: read by its shape alone
# The kinds of an operand that names no host: a short number in it is a version, an amount or a name of digits.
_HOSTLESS = ("text", "file", "credential", "line")


def _operand_hosts(slot: Slot | None, t: str, any_shape: bool, server: bool, command: bool, shell: bool) -> list[str]:
    """The host candidates operand `t` names by its slot: what its pattern finds, else what its form says, else by its
    shape (`_shaped`). `server`: a host slot after the first; `any_shape`, `command`, `shell`: as `slot_hosts`."""
    slot = slot or _NO_SLOT
    url_tool, remote_spec = slot.kind == "url", "remote" in slot.forms
    any_shape = command if shell and "bare" in slot.forms else any_shape
    word_host = "bare" in slot.forms and not server
    if (hosts := _pattern_hosts(slot, t)) or slot.kind == "number":
        return hosts
    if "target-spec" in slot.forms:
        return hosts_after_at(t) if "@" in t else []
    if "unc" in slot.forms:
        return [m.group(1)] if (m := UNC_HOST.match(t)) is not None else []
    if "field" in slot.forms and (hosts := _field_hosts(slot.fields, t)):
        return hosts
    if "service" in slot.forms and networks(target := re.split("[:,]", _past_scheme(t), maxsplit=1)[0]):
        return [target]
    if VAR_REF.search(_after_at(t)):
        held = _host_text(_after_at(_past_scheme(t) if url_tool else t))
        if remote_spec and "bare" not in slot.forms and local_file(held):
            return []                              # `scp $F.sh u@h:/tmp/`
        if remote_spec or url_tool:                # a URL's host ends at its port, path, query or fragment, or at
            # an `&` that glues a query on (`"$base&$qs"`)
            held = _url_host(held) if url_tool else held.split(":", 1)[0]
        return [held] if (word_host or url_tool or remote_spec or server) and VAR_REF.search(held) else []
    shaped = _shaped(t, word_host, url_tool, remote_spec, any_shape, server, command)
    if slot.kind in _HOSTLESS and not slot.forms:  # only an address or a network written in full counts
        return [h for h in shaped if network(h.strip("[]")) is not None]
    return shaped


def _pattern_hosts(slot: Slot | None, value: str) -> list[str]:
    """The hosts of the texts of `value` its slot's pattern finds (`spelled`), each read as a host option's value is."""
    return [h for text in spelled(slot, value) for h in _list_hosts(text)]


def _option_hosts(arg: Arg, consumes: bool, command: bool, shell: bool) -> list[str]:
    """The host candidates option `arg` names by its slot: what its pattern finds, else what its kind and form say.
    `consumes`: the tool's unlisted options take the next word, so that one the row misses hides no dotted host;
    `command`, `shell`: as `slot_hosts`."""
    value, slot = arg.value, arg.slot
    if hosts := _pattern_hosts(slot, value or ""):
        return hosts
    if consumes and not placed(slot):
        return consumed_host(value) if value and len(arg.words) > 1 else []
    if slot is None or value is None or slot.kind not in ("host", "url") or "range-pair" in slot.forms:
        return []
    if slot.kind == "url":                   # read as a URL operand is: a scheme-less host a dotted name (`ffuf -u FUZZ`)
        return _operand_hosts(slot, value, False, False, command, shell)
    if arg.option[:1] != "-":
        return hosts_after_at(SEP.split(value)[0])
    if "field" in slot.forms:
        return _field_hosts(slot.fields, value)
    if "unc" in slot.forms and (unc := UNC_HOST.match(value)) is not None:
        return [unc.group(1)]
    return _list_hosts(value)


def _one_host(row_operands: tuple[Slot, ...], slot: Slot | None) -> bool:
    """Whether `slot` is the first operand of a row and takes its one host: what follows names none of it."""
    return slot is not None and bool(row_operands) and slot is row_operands[0] and slot.kind == "host" \
        and "bare" in slot.forms and not slot.repeat


@cache
def _grammar(name: str, sub: str) -> tuple[Grammar, int]:
    """(what tool `name` reads after its subcommand `sub`, "" before one; the operand slot it goes on from). The row's
    options stay, and so do its operands, `sub` the first, where they name a host and the variant's none."""
    row = by_name()[name]
    variant = next((v for v in row.variants if sub in v.names), row)
    named, own = (any(s.kind in ("host", "url") or s.host for s in g.operands) for g in (row, variant))
    operands, at = (variant.operands, 0) if own or not named else (row.operands, operand_slot(row.operands, 0, sub)[1])
    return Grammar(options={**row.options, **variant.options}, operands=operands), at


def slot_hosts(name: str, source: Exact, any_shape: bool, command: bool, sub: str = "", shell: bool = True
               ) -> Iterator[tuple[Arg, Slot | None, list[str]]]:
    """(argument, its slot, the host candidates it names) for each argument `source` gives tool `name` of `SLOTTED`,
    past subcommand `sub`. `any_shape`: a bare word counts in a URL slot that lacks the form `bare`; `command`: the tool is
    its command's own word. `shell` False: a program's text spells the line, where a URL slot's form says nothing."""
    row, (grammar, at) = by_name()[name], _grammar(name, sub)
    operands = grammar.operands
    for arg in arguments(name, row, source, grammar):
        if arg.index < 0:
            if arg.slot is not None and arg.slot.kind == "argv":
                return
            yield arg, arg.slot, _option_hosts(arg, row.by == "flags", command, shell)
            if (variant := next((v for v in row.variants if arg.option in v.names), None)) is not None:
                operands, at = variant.operands, 0
            continue
        if not sub and not arg.index and any(arg.value in v.names for v in row.variants):
            yield from slot_hosts(name, source, any_shape, command, arg.value or "", shell)
            return
        slot, at = operand_slot(operands, at, arg.value or "")
        if slot is not None and slot.kind == "argv":
            return
        server = slot is not None and "bare" in slot.forms and slot is not operands[0]
        hosts = _operand_hosts(slot, arg.value or "", any_shape, server, command, shell)
        yield arg, slot, hosts
        if _one_host(operands, slot):
            if hosts:
                return            # what follows names none of it: nc's port, ssh's remote command
            at = 0


def _past_scheme(t: str) -> str:
    """URL `t` past its scheme where that scheme names a network host (`http://$H/`: `$H/`), the word bash makes of a
    URL tool's argument read as a URL; else `t`."""
    m = _SCHEME.match(t)
    return t[m.end():] if m is not None and _network_scheme(m.group(1)) else t


# Where a URL's host ends: its port, path, query or fragment, or an `&` that glues a query on.
_URL_HOST_END = frozenset(":/?#&")


def _url_host(text: str) -> str:
    """The host the authority `text` of a URL starts with, its variables whole (`${H:-x}:80`: `${H:-x}`), an IPv6
    literal's brackets left off (`[${V6}]:${P}`: `${V6}`)."""
    ends, start = (frozenset("]"), 1) if text.startswith("[") else (_URL_HOST_END, 0)
    depth = 0
    for i in range(start, len(text)):
        if text.startswith("${", i):
            depth += 1
        elif text[i] == "}" and depth:
            depth -= 1
        elif not depth and text[i] in ends:
            return text[start:i]
    return text[start:]


# A string literal: one-line '…', "…", a `…` template, or a triple-quoted one across lines.
STRING_LIT = re.compile(r'"""[\s\S]*?"""|\'\'\'[\s\S]*?\'\'\'|`[^`]*`|"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'')
# What a URL host's closing quote may carry before the literal ends: the quotes, then closing punctuation.
_QUOTE_TAIL = re.compile(r"[\"'`]+[)\]},;]*")
# A literal that starts with a URL scheme: joined on, it would put `://` after the host, which ends it at the `:`.
_NEXT_URL = re.compile(r"[\"'`][a-z][a-z0-9+.\-]*://", re.IGNORECASE)


def _network_scheme(scheme: str, *, named: bool = False) -> bool:
    """Whether a URL of `scheme` names a network host: any but `NON_NETWORK_SCHEMES`, a compound one by its last part.
    `named`, outside a tool's own URL argument: one of its parts must also be in `NETWORK_SCHEMES`."""
    parts = scheme.lower().split("+")
    return parts[-1] not in NON_NETWORK_SCHEMES and (not named or any(part in NETWORK_SCHEMES for part in parts))


# An XML namespace declaration up to the opening quote of its value (`<Task xmlns="`). With no blank around its `=` and
# no shell separator before it, the URL is glued to `xmlns=` in one shell word, which no tool reads as a URL.
_XMLNS = re.compile(r"<[A-Za-z_][^<>;|&]*\sxmlns(?::[\w.-]+)?=\\?[\"']$")
_XMLNS_WINDOW = 512


def url_matches(text: str, start: int = 0, end: int | None = None) -> list[re.Match[str]]:
    """Every URL host of `text[start:end]` in order, each match with its `scheme` and `host`. Where the authority's host
    differs (`_URL_AUTHORITY_HOST`) it comes too, first: parsers disagree on which of the two they reach."""
    out = []
    end = len(text) if end is None else end
    for m in URL_HOST.finditer(text, start, end):
        first = _URL_AUTHORITY_HOST.match(text, m.start(), end)
        if first is not None and first.span("host") != m.span("host"):
            out.append(first)
        out.append(m)
    return out


def network_url(m: re.Match[str]) -> bool:
    """Whether URL match `m`, read outside a tool's own URL argument, names a network host: by its scheme, and not as
    the value of an XML namespace declaration (`_XMLNS`), which is a name no XML reader fetches."""
    return _network_scheme(m.group("scheme"), named=True) \
        and _XMLNS.search(m.string, max(0, m.start() - _XMLNS_WINDOW), m.start()) is None


def text_url(m: re.Match[str]) -> str:
    """The name URL match `m`, read outside a tool's own URL argument, starts its authority with where that is free
    text: under a scheme neither table of schemes holds (`myapp://evil.com/cb`); "" for any other URL."""
    scheme = m.group("scheme")
    if not _network_scheme(scheme) or _network_scheme(scheme, named=True):
        return ""
    name = re.match(r"[\w.-]*", m.group("host"))
    return name.group() if name is not None else ""


def _glued(part: str, joins: bool = False) -> list[str]:
    """The hosts one part of a URL's host names: the text as written, the name it starts with where a shell, a string's
    reader or prose ends the host, or both where readers differ. `joins`: more may follow (`_closing_quote`)."""
    m = _HOST_GLUED.fullmatch(host := part.rstrip("."))
    if m is None:
        return [part]                                    # nothing glued on, or no name at its start (`{host}`, `%s`)
    name, tail = m.group(1).strip("."), m.group(2)
    named = any(c.isalnum() for c in tail)
    if "." in host and (named or joins or not _EXPANDS.isdisjoint(tail)):    # a URL parser reads the tail into the name
        return [part, name] if tail[0] in _HOST_CLOSERS else [part]
    if not named:
        return [name]                                    # `$(curl http://h.test)`, `'http://h.test'/x`, `http://h*`
    return [part] if tail[0] == "$" else [part, name]    # an expansion's host (`web$i`); `db"''host`, `web{n}`


def _closing_quote(m: re.Match[str], end: int) -> tuple[int, bool]:
    """(where in the host of URL `m` the quote stands that closes its string literal, 0 when none does; whether the
    literal may join on to more host text before `end`: another literal that starts no URL, `+`, `.`, a glued word)."""
    text = m.string
    h = m.group("host")
    q = next((i for i, c in enumerate(h) if c in "\"'`"), -1)
    if q <= 0 or not _QUOTE_TAIL.fullmatch(h[q:]):
        return 0, False
    i = m.end()
    rest = text[i:end].lstrip(" \t\r\n")
    ends = (h[-1] in ")]},;" or i == end or text[i] in ",;&|)]}/:?#"
            or (text[i].isspace() and (not rest or rest[0] not in "\"'`+.%\\{[" or _NEXT_URL.match(rest))))
    return q, not ends


def _written_hosts(m: re.Match[str], end: int) -> list[str]:
    """The hosts network URL `m` names as written, to the quote that closes its literal unless the literal joins on. One
    holding an `@` (`http://a@h1@h2/`) is each part between them: parsers disagree on which one they reach."""
    h = m.group("host")
    q, joins = _closing_quote(m, end)
    host = h[:q] if q and not joins else h
    return [name for part in host.split("@") if part for name in _glued(part, joins)]


def url_hosts(m: re.Match[str], end: int) -> Iterator[tuple[str, tuple[int, int]]]:
    """The hosts of network URL `m`, whose reader stops at `end`, each with where it stands. A dotted piece after the
    cut (`http://h,b.example`) is one too: a parser that keeps the `,` in the host resolves a name under its domain."""
    made = _BRACED_HOST.match(m.string, m.start("host"), end)
    yield from ((h, m.span("host")) for h in (_written_hosts(m, end) if made is None else braces(made.group())))
    j = (made or m).end()
    while (piece := _URL_CUT_PIECE.match(m.string, j, end)) is not None:
        if "." in piece.group(1):
            yield piece.group(1).strip("."), piece.span(1)
        j = piece.end()


def host_of(value: str) -> str:
    """The host a variable's value names where a host goes: a URL's ("" under a scheme that names no network host), an
    address, a network or a range, else that of `user@host`, `host:port` or a name (`magi.addresses.host_text`)."""
    v = value.strip()
    if (s := _SCHEME.match(v)) is not None and not _network_scheme(s.group(1)):
        return ""
    m = URL_HOST.match(v)
    if m is not None:
        return m.group("host")
    bare = _after_at(v, path_ends=False)
    if networks(bare):
        return bare
    found = host_text(v)          # text no reader can take apart stays a name, for the scope check to refuse
    return found if found is not None else re.split(r"[/?#]", bare, maxsplit=1)[0]


def hosts_of(value: str) -> list[str]:
    """The hosts a variable's value names where a host goes: `host_of(value)`, and for a URL the authority's host
    too where that differs (`_URL_AUTHORITY_HOST`)."""
    first = _URL_AUTHORITY_HOST.match(value.strip())
    hosts = [first.group("host") if first is not None and _network_scheme(first.group("scheme")) else "", host_of(value)]
    return list(dict.fromkeys(h for h in hosts if h))
