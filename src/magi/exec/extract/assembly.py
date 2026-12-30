"""The destinations of a line, found and assembled off its walk (`walk.Line`). The package's docstring lists their
shapes; `docs/architecture/scope.md` describes the design.

`find` gives what the line names, each a `walk.Candidate` with its place and its tier, in the order the line names them:
what the shape readers find in the line's pieces (`_pieces`), and what its tools take (`roles.read`), which comes with a
tier of its own. `assembled` makes the destinations of the candidates, and `found` sorts them by tier for the scope
check."""
from __future__ import annotations

import bisect
import functools
import ipaddress
import re
import shlex
import urllib.parse
from collections.abc import Callable, Iterable, Iterator
from dataclasses import replace
from typing import NamedTuple

from magi.addresses import NUMERIC_V4, RANGES, hostname, literal, network, networks, reached
from magi.exec.extract import roles
from magi.exec.extract.arguments import Arg, is_text
from magi.exec.extract.files import unreached
from magi.exec.extract.hosts import (
    DEV_TCP,
    ENCODED,
    HOSTNAME,
    IPV4,
    STRING_LIT,
    UNC_HOST,
    expansion_host,
    network_url,
    pinned,
    text_url,
    traced_hosts,
    url_hosts,
    url_matches,
)
from magi.exec.extract.readings import HOLDERS, own_names
from magi.exec.extract.resolve import language, program, row
from magi.exec.extract.shell import (
    EXPANSION,
    VAR_REF,
    closing_backticks,
    command_name,
    unquote,
)
from magi.exec.extract.tables import (
    CC_TLDS,
    COMPOUND_HEADS,
    DECLARERS,
    FILE_EXT,
    LIST_READERS,
    MENTION_TOOLS,
    PLAIN_VALUE,
    RESERVED_TLDS,
    SENDERS,
    SPOOF_HEADERS,
    WRITE_REDIRS,
    Reader,
)
from magi.exec.extract.trace import VAR_HOST_END, Env
from magi.exec.extract.walk import (
    Candidate,
    Command,
    Kind,
    Line,
    Place,
    Redirection,
    Span,
    Text,
    Tier,
    Token,
    Trace,
    made_at,
    walk,
)

# A fuzzer: what it sends replaces a placeholder with each word of its list (ffuf/wfuzz `FUZZ`, gobuster's patterns).
_FUZZER = re.compile(r"(?<![\w.-])(?:ffuf|wfuzz|gobuster)(?![\w.-])")


def _reference(host: str) -> bool:
    """Whether host-position text `host` holds a variable or a substitution, which only the trace can read."""
    return VAR_REF.search(host) is not None or EXPANSION.search(host) is not None


def placeholder(host: str) -> bool:
    """Whether `host` holds `FUZZ` (any case) or a `§` marker, which a fuzzer replaces with each word of its list.
    Outside a host position, what a fuzzer puts there is sent to the URL's host, so the name is no destination."""
    return "fuzz" in host.lower() or "§" in host


# An identifier chain (`math.pi`, `o.email`, `self.session.id`): what program text writes outside its strings.
_IDENT_CHAIN = re.compile(r"[a-z_][a-z0-9_]*(?:\.[a-z_][a-z0-9_]*)+", re.IGNORECASE)
# A product version (`Chrome/126.0.0.0`, `curl/8.5.0.1`): a name, a slash and a dotted quad is a version string, never a
# destination (a bare `/1.2.3.4` path segment stops counting with it; `//` before a quad is a URL's).
_VERSION = re.compile(r"[A-Za-z][\w.+-]*/(\d{1,3}(?:\.\d{1,3}){3})(?![\w/.-])")
# The value of a spoofable identity header (`X-Real-IP: 10.0.0.1`, `"User-Agent": "…"`, `-H 'X-Forwarded-For: a, b'`):
# from the colon to a quote, backslash or line end. Whatever address it carries is sent to the URL's host.
_SPOOF_VALUE = re.compile(rf"(?<![\w-])(?:{'|'.join(SPOOF_HEADERS)})[\"']?[ \t]*:[ \t]*[\"']?([^\"'\\\n]*)", re.IGNORECASE)

# A namespace statement alone on its line (`import java.io.*;`, `from a.b import c`): its dotted names are package
# paths. A word or a quote past the statement leaves the line as text, whose names count.
_PATH = r"[A-Za-z_]\w*(?:\.(?:[A-Za-z_]\w*|\*))*"
_ITEM = rf"{_PATH}(?:[ \t]+as[ \t]+[A-Za-z_]\w*)?"
_NAMESPACE_STATEMENT = re.compile(
    r"^[ \t]*(?:(?:public|private|internal|protected|static|global|unsafe|export)[ \t]+)*(?:"
    rf"(?:import|using|use|package|namespace|module|library|extern[ \t]+crate)[ \t]+(?:static[ \t]+)?"
    rf"(?:[A-Za-z_]\w*[ \t]*=[ \t]*)?{_ITEM}(?:[ \t]*,[ \t]*{_ITEM})*"
    rf"|from[ \t]+{_PATH}[ \t]+import[ \t]+(?:\*|[A-Za-z_]\w*(?:[ \t]*,[ \t]*[A-Za-z_]\w*)*)"
    r")[ \t]*[;{]?[ \t]*$", re.MULTILINE)


class _Source(NamedTuple):
    """A source in a text (`_Find._sources`): where it starts and ends, and the spans of its string literals."""
    start: int
    end: int
    literals: list[tuple[int, int]]


def _code_reference(text: str, m: re.Match[str], sources: list[_Source]) -> bool:
    """Whether dotted token `m` is program text, no host: called or assigned (`m.group(1)`, `o.email=`), or in a source
    an identifier chain outside every string literal (`math.pi`) or inside one as code (`_literal_code`)."""
    if text[m.end():m.end() + 1] in ("(", "="):
        return True
    if not _IDENT_CHAIN.fullmatch(m.group(1)):
        return False
    if (src := next((s for s in sources if s.start <= m.start() < s.end), None)) is None:
        return False
    lit = next((s for s, e in src.literals if s <= m.start() < e), None)
    return lit is None or _literal_code(text, m.start(), lit)


def _literal_code(text: str, at: int, start: int) -> bool:
    """Whether the name at `at`, in the literal that opens at `start`, is code the literal holds: the nearest bracket
    open before it, with no quote between, opens an interpolation (`f"{node.name}"`) or a call (`'''f(ps.app)'''`)."""
    depth = 0
    for k in range(at - 1, start, -1):
        c = text[k]
        if c in "\"'`":
            return False
        if c in ")]}":
            depth += 1
        elif c in "([{" and depth:
            depth -= 1
        elif c == "(":
            return text[k - 1].isalnum() or text[k - 1] == "_"
        elif c == "{":
            return text[k - 1] in "$#" or _f_string(text, start)
    return False


def _f_string(text: str, start: int) -> bool:
    """Whether the string literal that opens at `start` is a Python f-string: an `f` among its prefix letters."""
    j = start
    while j > 0 and start - j < 2 and text[j - 1] in "rRfFbB":
        j -= 1
    return "f" in text[j:start].lower() and not (j and (text[j - 1].isalnum() or text[j - 1] == "_"))


def destinations(text: str, tlds: set[str]
                 ) -> tuple[list[tuple[str, ipaddress.IPv4Network | ipaddress.IPv6Network]], list[str]]:
    """Every destination `text` names, read as a file's content with no variable traced (`assembled`)."""
    return assembled(walk(text), Reader.CONTENT, None, tlds)


# A single-label name in a tool's host position, a `/dev/tcp` host or a traced value: letters, digits and hyphens.
_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
# A URL's dotless host that is a name: it starts as one does, whatever follows (`web_1`, `web{n}`). One that starts
# otherwise is a placeholder a program fills in (`{host}`, `%s`) or no host (the quote of `"http://" + h`).
_URL_LABEL = re.compile(r"[\w-]")


class _Found:
    """The destinations found so far, each once by its canonical token: addresses as (token, network), then names;
    `unread`: a contact among them holds a reference nothing traces."""

    def __init__(self, tlds: set[str]):
        self.tlds = tlds
        self.seen: set[str] = set()
        self.ips: list[tuple[str, ipaddress.IPv4Network | ipaddress.IPv6Network]] = []
        self.hosts: list[str] = []
        self.unread = False

    def address(self, *nets: ipaddress.IPv4Network | ipaddress.IPv6Network) -> bool:
        """Add `nets`, a single address by itself, a wider network by its CIDR; whether there is any."""
        for net in nets:
            if (tok := str(net.network_address) if net.num_addresses == 1 else str(net)) not in self.seen:
                self.seen.add(tok)
                self.ips.append((tok, net))
        return bool(nets)

    def name(self, h: str) -> None:
        if h not in self.seen:
            self.seen.add(h)
            self.hosts.append(h)

    def join(self, other: _Found) -> None:
        self.address(*(net for _tok, net in other.ips))
        for h in other.hosts:
            self.name(h)

    def candidate(self, raw: str, positional: bool, url: bool = False) -> None:
        """Add what host candidate `raw` names. `positional`: it stands in a host position, where any shape counts; in
        free text only a dotted name under a plausible TLD does. `url`: it is a URL's host, `positional` too."""
        h = hostname(raw)
        if not h or h in self.seen or h.endswith(RESERVED_TLDS) or self.address(*networks(h)):
            return
        if NUMERIC_V4.fullmatch(h):         # four parts that are no address (`999.1.1.1`) are a name to be resolved
            if h.count(".") < 3:
                return            # a port, a size or a duration
        elif "." in h:
            tld = h.rsplit(".", 1)[-1]
            if not url and tld in FILE_EXT and not (positional and tld in CC_TLDS):
                return            # a file's name; in a host position a country code's is a host (`nc acme.pl 443`)
            if not positional and not (tld in CC_TLDS or tld in self.tlds or _listed(h, self.tlds)):
                return            # a free-text dotted non-host token (http.server, pkg.module)
        elif not positional or (_URL_LABEL if url else _LABEL).match(h) is None:
            return                # a dotless token that is no host-position name
        self.name(h)


def _listed(h: str, tlds: set[str]) -> bool:
    """Whether the free-text table `tlds` lists dotted name `h` by itself: `h`, or `.d` for `h` or a domain above it
    (`ScopeCheck.tlds`: scope.out's names, read whatever their last label)."""
    if h in tlds:
        return True
    labels = h.split(".")
    return any("." + ".".join(labels[i:]) in tlds for i in range(len(labels)))


# A host name argument: DNS-ish labels (underscores allowed), at least one letter somewhere.
_HOST_ARG = re.compile(r"(?=.*[a-z])[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?(?:\.[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?)*")


def destination(host: str) -> tuple[list[tuple[str, ipaddress.IPv4Network | ipaddress.IPv6Network]], list[str]]:
    """The destination bare host argument `host` names whatever its TLD, in the shape `destinations` returns; a reserved
    name names none. ValueError when it is no single host name or address (a port, a path, a second word)."""
    h = hostname(host)
    if h.endswith(RESERVED_TLDS):
        return [], []
    if h and (addr := literal(h)) is not None:
        return [(str(addr), ipaddress.ip_network(addr))], []
    if len(h) > 253 or not _HOST_ARG.fullmatch(h):
        raise ValueError(f"{host!r} is not a single host name or address")
    return [], [h]


# ------------------------------------------------------------- the find stage and the assembly, on the walk's product

type _Addresses = list[tuple[str, ipaddress.IPv4Network | ipaddress.IPv6Network]]
_SHELL_READ = (Reader.EXEC, Reader.SCRIPT, Reader.TYPED)     # the readers that read a line as commands


class _Piece(NamedTuple):
    """One piece of a line, which the shape readers read by itself: a word, a redirection's target, a comment or a
    here-doc's body of one of its texts (`_Words`), or the whole of a text nothing splits into words."""
    span: Span                               # where it stands in the line
    tier: Callable[[Kind, Span], Tier]       # the tier of a candidate of a kind at a span of the line, in the piece
    text: int = 0                            # which text of the line holds it (`Line.texts`)
    base: int = 0                            # where that text starts in the line
    command: int | None = None               # the command of that text that holds it
    arg: Arg | None = None                   # the argument of that command it is part of
    apart: tuple[Span, ...] = ()             # the texts in it read piece by piece: what starts in one is that one's
    file: bool = False                       # the file a redirection writes, in which no free-text name stands

    def finds(self, rx: re.Pattern[str], text: str) -> Iterator[re.Match[str]]:
        """The matches of `rx` in the piece, `text` being the line's, but those that start in a text read apart, after
        which the reader goes on."""
        pos, end = self.span
        while (m := rx.search(text, pos, end)) is not None:
            past = next((e for s, e in self.apart if s <= m.start() < e), None)
            if past is None:
                yield m
            pos = m.end() if past is None else past


def _unnamed(text: str, m: re.Match[str], sources: list[_Source], skipped: bool, fuzzing: bool) -> str:
    """Why dotted name `m` names no host where it stands, "" when it does: "escape", an escape's digits (`%2Fhost`);
    "source", program text; "placeholder", on a fuzzer's line; "place", a place that holds none (`skipped`)."""
    if text[m.start() - 1:m.start()] == "%" and re.match(r"[0-9a-f]{2}", m.group(1), re.IGNORECASE):
        return "escape"
    if _code_reference(text, m, sources):
        return "source"
    if fuzzing and placeholder(m.group(1)):
        return "placeholder"
    return "place" if skipped else ""


# What every shape the readers of a piece look for holds one of: a dot, a slash, a backslash or an escape's `%`.
_SHAPED = re.compile(r"[./\\%]")
# A URL up to the character that ends its authority.
_AUTHORITY = re.compile(r"[a-z][a-z0-9+.-]*://[^/?#]*[/?#]", re.IGNORECASE)


def _decoded(text: str, m: re.Match[str]) -> Iterator[tuple[Span, str]]:
    """(where it stands, its decoded text) for each part of `m`, a match of `hosts.ENCODED`, that decodes to another
    text. A URL's path, query and fragment are a part apart, so a name decoded from them has the tier of that place."""
    start, end = m.span()
    cut = at.end() if (at := _AUTHORITY.search(text, start, end)) is not None else end
    for span, written in (((start, cut), text[start:cut]), ((cut, end), text[cut - 1:end] if cut < end else "")):
        if (plain := urllib.parse.unquote(written)) != written:
            yield span, plain


class _Find:
    """The find stage of a line read by one reader (`read`): what the shape readers find in each of its pieces
    (`_pieces`) and what its tools take (`roles.read`), each a candidate with its place and its tier."""

    def __init__(self, line: Line, reader: Reader) -> None:
        self.line, self.text, self.reader = line, line.text, reader
        self.fuzzing = _FUZZER.search(self.text) is not None
        self.sources = self._sources()
        # a program's namespace statements; and, on a typed line, whose reader may cut no words, its spoofed values
        self.statements = _spans(_NAMESPACE_STATEMENT.finditer(self.text)) if reader is Reader.PROGRAM else []
        self.spoofed = [_unquoted(m) for m in _SPOOF_VALUE.finditer(self.text)] if reader is Reader.TYPED else None
        self.closers = functools.cache(self._closers)
        self.pins = functools.cache(self._pins)
        self.out: list[Candidate] = []

    def read(self) -> tuple[Candidate, ...]:
        for p in _pieces(self.line, self.reader):
            for m in p.finds(VAR_REF, self.text) if p.command is not None else ():
                self._add(p, Kind.VARIABLE, m.group(), m.span(), of=Kind.NAME)
            if _SHAPED.search(self.text, *p.span) is None:
                continue
            urls, devices = url_matches(self.text, *p.span), [*p.finds(DEV_TCP, self.text)]
            self._addresses(p, {m.end("host") for m in urls} | {m.end(1) for m in devices})
            for m in devices:
                self._add(p, Kind.DEVICE, m.group(1), m.span(1))
                self._reference(p, m.start(1), m.group(1), Kind.DEVICE)
            self._urls(p, urls)
            for m in p.finds(HOSTNAME, self.text):
                placed = p.file or _holding(self.statements, m.start()) is not None
                self._add(p, Kind.NAME, m.group(1), m.span(1),
                          _unnamed(self.text, m, self.sources, placed, self.fuzzing))
            for m in p.finds(UNC_HOST, self.text) if self.reader is not Reader.PROGRAM else ():
                self._add(p, Kind.UNC, m.group(1), m.span(1))
            for m in p.finds(ENCODED, self.text):
                for span, plain in _decoded(self.text, m):
                    self._add(p, Kind.DECODED, plain, span)
        for hit in roles.read(self.line, self.reader):
            self._hit(hit)
        return tuple(sorted(map(self._pinned, self.out), key=lambda c: c.place.at))

    def _pinned(self, c: Candidate) -> Candidate:
        """`c`, a mention where its line gives another address to connect to for the host it names (`hosts.pinned`)."""
        if c.tier is not Tier.CONTACT or c.place.command is None or c.place.arg is None or self.line.itself.open \
                or self.reader is Reader.CONTENT:
            return c
        host = self.pins(c.place.text, c.place.command).get(c.place.arg.words[-1], "")
        named = c.value in host if c.kind is Kind.VARIABLE else host == hostname(c.value)
        return replace(c, tier=Tier.MENTION) if host and named else c

    def _pins(self, k: int, n: int) -> dict[int, str]:
        c = self.line.part(k).commands[n]
        return pinned(c.name, list(dict.fromkeys(a for w in range(len(c.words)) if (a := self.line.arg(k, c, w)) is not None)))

    def _add(self, p: _Piece, kind: Kind, value: str, span: Span, skipped: str = "", *, of: Kind | None = None) -> None:
        """Add a candidate found at `span` of the line in piece `p`. `of`: the kind it is placed as, if not `kind`."""
        place = Place(p.text, (span[0] - p.base, span[1] - p.base), p.command, p.arg, span[0])
        self.out.append(Candidate(kind, value, p.tier(of or kind, span), place, skipped))

    def _hit(self, hit: roles.Hit) -> None:
        """Add what a tool takes."""
        command, arg = (hit.command, None) if hit.span is None else self.line.holder(hit.text, hit.span[0])
        self.out.append(Candidate(hit.kind, hit.value, hit.tier, Place(hit.text, hit.span, command, arg, hit.at), ""))

    def _urls(self, p: _Piece, urls: list[re.Match[str]]) -> None:
        """The hosts of `urls`, those of `p`; an unknown scheme's authority is free text: a name under a TLD counts."""
        end = p.span[1] if self.spoofed is None else len(self.text)
        for m in urls:
            at = m.start("host")
            if any(s <= at < e for s, e in p.apart):
                continue
            if network_url(m):
                for h, span in url_hosts(m, end):
                    self._add(p, Kind.URL, h, span)
                self._reference(p, at, m.group("host"), Kind.URL)
            elif name := text_url(m):
                self._add(p, Kind.NAME, name, (at, at + len(name)))

    def _reference(self, p: _Piece, start: int, host: str, of: Kind) -> None:
        """Add the text the trace reads for host `host` of a URL or a device (`of`), where it holds a reference: with
        its substitutions whole (`expansion_host`), else a URL's up to a quote or `)`, a device's as matched."""
        if EXPANSION.search(host):
            host = expansion_host(self.text, start, p.span[1], self.closers(p.span))
        elif of is Kind.URL:
            host = VAR_HOST_END.match(host).group(0)  # type: ignore[union-attr]
        if _reference(host):
            self._add(p, Kind.REFERENCE, host, (start, start + len(host)), of=of)

    def _closers(self, span: Span) -> frozenset[int]:
        """Where in the line the backticks stand that close a substitution of the piece at `span`."""
        return frozenset(span[0] + k for k in closing_backticks(self.text[span[0]:span[1]]))

    def _addresses(self, p: _Piece, ends: set[int]) -> None:
        """Add the ranges and the addresses of `p`, an address with why it names nothing there ("version", "spoof"). The
        `/N` after one is its prefix but where a URL's or a device's host ends (`ends`): its path or its port."""
        number = p.arg is not None and p.arg.slot is not None and p.arg.slot.kind == "number"
        versions = {m.start(1) for m in p.finds(IPV4 if number else _VERSION, self.text)}
        spoofed = _spans(p.finds(_SPOOF_VALUE, self.text), 1) if self.spoofed is None else self.spoofed
        ranges = [m for rx in RANGES for m in p.finds(rx, self.text)
                  if _holding(spoofed, m.start()) is None and reached(m.group())]
        for m in ranges:
            self._add(p, Kind.RANGE, m.group(), m.span())
        for m in p.finds(IPV4, self.text):
            at = m.start(1)
            if not any(r.start() <= at < r.end() for r in ranges):
                why = "version" if at in versions else "spoof" if _holding(spoofed, at) is not None else ""
                named = 1 if m.end(1) in ends else 0
                self._add(p, Kind.ADDRESS, m.group(named), m.span(named), why)

    def _sources(self) -> list[_Source]:
        """The sources in the line, whose own names name no host: a program's, the whole text or one a command is given
        inline where the line spells it; of a source `readings` reads, its own names alone."""
        programs = [(0, len(self.text))] if self.reader is Reader.PROGRAM else [
            (at, at + len(held.text)) for k, held in enumerate(self.line.texts)
            if held.how == "program" and held.program not in HOLDERS and (at := self.line.stands(k)) is not None]
        return [_Source(s, e, _spans(STRING_LIT.finditer(self.text, s, e))) for s, e in programs] \
            + ([_Source(s, e, []) for s, e in own_names(self.line)] if self.reader in _SHELL_READ else [])


def _unquoted(m: re.Match[str]) -> Span:
    """Where the value of spoofed header `m` (`_SPOOF_VALUE`) stands on a typed line: to its first blank where no quote
    opened before it is open (`-H X-Real-IP:10.0.0.1 http://h/`)."""
    start, end = m.span(1)
    opened = sum(m.string.count(q, max(m.start() - 1, 0), start) for q in "\"'")
    return start, end if opened % 2 else start + len(m.group(1).split(maxsplit=1)[0] if m.group(1).strip() else "")


def _spans(ms: Iterable[re.Match[str]], group: int = 0) -> list[Span]:
    """Where group `group` of each match stands."""
    return [m.span(group) for m in ms]


def find(line: Line, reader: Reader) -> tuple[Candidate, ...]:
    """The candidates of `line` read as `reader` reads it (`Line.candidates`, which keeps them), in the order the line
    names them."""
    return _Find(line, reader).read()


def _host_values(line: Line, c: Candidate, reader: Reader, env: Env | None) -> tuple[str, ...] | None:
    """The hosts reference `c` names, its variables traced on top of `env` (None: no tracing); None when one is untraced
    or holds a file's content (`while read h`). Of a program's variables only its arguments are traced."""
    if env is None or reader is Reader.PROGRAM and not roles.POSITIONAL.fullmatch(c.value):
        return None
    trace = Trace.fixed(env) if reader is Reader.PROGRAM else line.env(env)
    part = line.texts[c.place.text].read
    name = "" if part is None or c.place.command is None else part.commands[c.place.command].name
    if not (vals := trace.values(c.value, c.place.at)):
        return None
    return tuple(dict.fromkeys(h for v in vals for h in traced_hosts(name, c.place.arg, v.split())))


def assembled(line: Line, reader: Reader, env: Env | None, tlds: set[str]) -> tuple[_Addresses, list[str]]:
    """((canonical token, network) of the addresses, the names) `line` names, its variables traced on top of `env`
    (None: no tracing). `tlds`: the plausible TLDs of free text, and names read there by themselves (`_listed`)."""
    taken = _assemble(line, line.candidates(reader), reader, env, tlds)
    return taken.ips, taken.hosts


def _assemble(line: Line, cs: tuple[Candidate, ...], reader: Reader, env: Env | None, tlds: set[str]) -> _Found:
    """`assembled` of candidates `cs` of `line`. Traced, a host that holds a reference is the trace's; with `env` None
    it is read as written, but a tool's that holds a substitution, which names nothing."""
    taken = _Found(tlds)
    for c in cs:
        if c.skipped or c.kind in (Kind.VARIABLE, Kind.RANDOM):
            continue             # what a variable in an argument holds, the line names where it sets it (`_contacts`)
        if c.kind is Kind.REFERENCE or c.kind in _WRITTEN and env is not None and _reference(c.value):
            if c.kind in (Kind.REFERENCE, Kind.HOST):
                hosts = _host_values(line, c, reader, env)
                taken.unread = taken.unread or hosts is None and c.tier is Tier.CONTACT
                for h in hosts or ():
                    taken.candidate(h, True)
        elif c.kind is Kind.DECODED:
            text = line.of(c.value)
            taken.join(_assemble(text, text.candidates(Reader.CONTENT), Reader.CONTENT, None, tlds))
        else:
            _TAKE[c.kind](taken, c.value)
    return taken


# The kinds whose text is a host as written: one that holds a reference is the trace's (`_assemble`).
_WRITTEN = (Kind.HOST, Kind.URL, Kind.DEVICE)
# What a candidate of each kind but a reference and a decoded text names.
_TAKE: dict[Kind, Callable[[_Found, str], object]] = {
    # in free text a number with a leading zero is no address (`01.02.03.04`)
    Kind.ADDRESS: lambda taken, v: (net := network(v)) and taken.address(net),
    Kind.RANGE: lambda taken, v: taken.address(*reached(v)),
    Kind.HOST: lambda taken, v: EXPANSION.search(v) or taken.candidate(v, True),
    Kind.URL: lambda taken, v: taken.candidate(v, True, url=True),
    Kind.DEVICE: lambda taken, v: taken.candidate(v.strip("[]"), True),
    Kind.NAME: lambda taken, v: taken.candidate(v, False),
    Kind.UNC: lambda taken, v: "." in v and not _reference(v) and not NUMERIC_V4.fullmatch(v) and taken.candidate(v, False),
}
# Why a candidate names no destination where it stands and is a mention there all the same (`Candidate.skipped`): the
# address a spoofable identity header carries is sent to the URL's host and stands for another machine.
_NOTED = frozenset({"spoof"})
# What a candidate's text may end with that is none of its name: what bash reads where a word or the text that holds it
# ends (the `)` of a substitution or a subshell, a redirection, a quote, a `}`), a backslash, a backtick.
_GLUED = ")<>\"'}\\`"
# The commands whose words that hold blanks are read piece by piece: one hands such a word to another machine as a
# command line, sets a variable any later word may expand, or lists a loop's values.
_LINE_WORDS = SENDERS | DECLARERS | COMPOUND_HEADS
# What ends a piece of a word read piece by piece: a blank or a separator; in a word a sender hands on or an unknown
# command takes, a quote or a bracket too, which the reader of that line takes off its own words.
_PIECE_END = re.compile(r"[\s;|&]")
_SENT_PIECE_END = re.compile(r"[\s;|&'\"`()\[\]<>]")
# What stands before the `://` of a URL that begins a word or the value of an option or an assignment (`--url=`,
# `-u`, `url=`): its scheme, after the schemes that wrap it (`jdbc:mysql://`).
_URL_HEAD = re.compile(r"(?:-{1,2}[\w.-]+[=:]?|[\w.-]+=)?(?:[a-z][a-z0-9+.-]*:)*[a-z][a-z0-9+.-]*", re.IGNORECASE)
# What stands before a host-shaped field of a word (`u@h`, `--opt=h`, `//h/share`, `\\h\share` or `\h\share`, `-ph`, an
# array's `H=(h`, a default's `${H:-h`), and the characters one of which ends it (`h:port`, `h/path`, `h,h2`).
_FIELD_START = re.compile(r"(?:.*[=:@\[;(]|.*\$\{\w+:?[-+?])?(?://|\\{1,2})?|-[a-z]", re.IGNORECASE | re.DOTALL)
_FIELD_END = ",:/;?#])}\\"
# What a word of a URL begins with past the address that its variable holds (`$T/fetch?url=`). Elsewhere the variable may hold
# a domain, and the target stands behind the account (`$D/$U@h`).
_PAST_BASE = re.compile(r"\$(?:\w+|\{\w+\})[/?]")


def _host_field(word: str, start: int, end: int, url: bool) -> bool:
    """Whether `word[start:end]`, in a word or a piece without blanks, is the whole of a host-shaped field: outside a
    URL, or in one that begins the word, a comma item or an option's value (`url`: the URL pass read it as a host)."""
    before, after = word[:start], word[end:]
    item = before[before.rfind(",") + 1:]
    if "://" not in item and (k := before.rfind("://")) >= 0 and any(ch in before[k + 3:] for ch in "/?#"):
        return False              # after a comma in a URL's path or query, where no other URL starts
    before = item
    if (k := before.rfind("://") if url else before.find("://")) >= 0:
        return _URL_HEAD.fullmatch(before, 0, k) is not None and (url or not any(ch in before[k + 3:] for ch in "/?#"))
    return _FIELD_START.fullmatch(before) is not None and (not after or after[0] in _FIELD_END)


def _inline(c: Command) -> frozenset[int]:
    """The words of `c` that are the program or the command line given inline to a program an earlier word names. Behind
    a wrapper no row names (`unbuffer python3 -c 'print()'`) the walk holds no text to read there."""
    given = ((k, program(name, c.argv[k + 1:])) for k, name in enumerate(map(command_name, c.argv)) if row(name) is not None)
    return frozenset(k + 1 + p.at for k, p in given if p is not None and p.how in ("line", "program"))


# A request's address in a program's literal, from its host or, behind the opening quote or one interpolated base, from its
# path, up to a point past the host with nothing between that ends an address.
_PAST_HOST = re.compile(r"(?:://[^\s/?#\"'`<>,;|\\]+|[\"'`](?:\$?\{[^\s{}]*\}|%s)?(?!//))[/?#&][^\s\"'`<>,;|\\]*\Z")
# The value of a header a program sends, in its own literal behind the header's (`"Host": "x"`, `("Origin", "x")`) or in one
# with it (`"Host: x"`). A key `host` is a connection's setting (`{"host": "db01"}`).
_SENT_HEADER = re.compile(r"(?:[\"'`\n]|\\n)(?:Host|Origin|Referer|X-[\w-]+)"
                          r"(?:[\"'`]\]?\s*(?::|,|=>|=)\s*[\[{(]?\s*b?[\"'`]|:)[^\"'`\\\n]*\Z")
_SAID_WITHIN = 4096                      # how far before a destination its request is looked for: past it, a contact


def _said(source: str, at: int) -> bool:
    """Whether what stands at `at` of program text `source` is what a request says to the host it goes to."""
    return any(p.search(source, max(0, at - _SAID_WITHIN), at) for p in (_PAST_HOST, _SENT_HEADER))


class _Words:
    """The pieces of a line read as commands (`text`), each with the tier of what stands in it (`walk.Tier`, ADR-0040).
    A text that stands in a word as written is read by its own."""

    def __init__(self, line: Line, reader: Reader) -> None:
        self.line = line
        # a typed line, whose reader may be no bash, has the higher tier of two readings: this one, and as content
        self.typed = _Literal(line) if reader is Reader.TYPED else None
        # what a script prints or sets, the line that runs it reads: nothing in one is aside
        self.lowest = Tier.ASIDE if reader is Reader.EXEC else Tier.MENTION
        self.made = functools.cache(made_at)
        self.inline = functools.cache(lambda k, n: _inline(line.part(k).commands[n]))    # of a text and a command of it
        self.held: dict[tuple[int, int], list[int]] = {}         # a text and a command of it: the texts it holds
        for k, held in enumerate(line.texts):
            if held.by is not None:
                self.held.setdefault(held.by, []).append(k)

    def text(self, k: int = 0, base: int = 0, apart: tuple[Span, ...] = (), contact: bool = False, kept: bool = False
             ) -> Iterator[_Piece]:
        """The pieces of text `k`, at `base` of the line, less what other texts read of it (`apart`). `contact`: a quote
        left open around it makes all of it a contact; `kept`: it stands in a value its tool keeps as text."""
        part = self.line.part(k)
        contact = contact or part.open
        words: dict[int, tuple[Command, int | None, bool]] = {}      # by where each starts: its command, which word of
        for c in part.commands:                                      # it, None for a redirection's, and a file it writes
            words |= {t.span[0]: (c, w, False) for w, t in enumerate(c.words)}
            words |= {r.span[0]: (c, None, self._written(k, r)) for r in c.redirections}
        for t in part.tokens:
            if t.kind == "op":
                continue
            if (word := words.get(t.span[0])) is not None:
                yield from self._word(k, base, t, *word, apart, contact, kept)
                continue
            taker = words.get(t.here.word) if t.here is not None else None       # the command a here-doc's body feeds
            # a comment no program reads, but the `#!` line that opens the line, the kernel's command line
            quiet = t.kind == "comment" and self.typed is None and not contact \
                and bool(k or t.span[0] or not part.text.startswith("#!"))
            said = taker is not None and not contact and self._said(k, t, taker[0])
            tier = self.lowest if quiet else Tier.MENTION if said else Tier.CONTACT
            yield _Piece((base + t.span[0], base + t.span[1]), _all(tier), k, base, None if taker is None else taker[0].index)

    def _written(self, k: int, r: Redirection) -> bool:
        """Whether redirection `r` of text `k` writes a file whose name names no host: on a line bash runs, a plain word
        (`PLAIN_VALUE`: `> out.info`, `2>err.name`), whatever its name, and no `/dev/` path."""
        return self.typed is None and not k and not self.line.itself.open and r.op in WRITE_REDIRS \
            and PLAIN_VALUE.fullmatch(r.written) is not None and not r.written.startswith("/dev/")

    def _word(self, k: int, base: int, t: Token, c: Command, w: int | None, file: bool, apart: tuple[Span, ...],
              contact: bool, kept: bool) -> Iterator[_Piece]:
        """The pieces of word `w` of `c` (None: a redirection's), which `t` is: those of each text that stands in it,
        then its own, all a contact where it gives a text not read there (a program, a line spelled otherwise)."""
        arg = None if w is None else self.line.arg(k, c, w)
        kept = kept or arg is not None and is_text(arg)
        inside, whole = apart, contact
        for j in self.held.get((k, c.index), ()):
            held = self.line.texts[j]
            if held.how == "substitution":
                at = held.span[0] if held.span is not None and t.span[0] <= held.span[0] < t.span[1] else None
                if at is None:
                    continue
            elif held.how == "stdin" or w is None or (
                    held.text not in c.argv[w] if held.words is None else not held.words[0] <= w < held.words[1]):
                continue
            elif held.read is None and held.how != "program" or (at := self.line.placed(j)) is None:
                whole = True
                continue
            span = (base + at, base + at + len(held.text))
            if held.read is None:
                said = held.how == "program"
                yield _Piece(span, lambda kind, at, said=said: Tier.MENTION if said and kind is not Kind.DEVICE
                             and _said(self.line.text, at[0]) else Tier.CONTACT, k, base, c.index, arg, inside)
            else:
                yield from self.text(j, span[0], inside, contact, kept)
            inside = (*inside, span)
        yield _Piece((base + t.span[0], base + t.span[1]), self._tier(k, base, t, c, w, whole, kept), k, base, c.index,
                     arg, inside, file)

    def _said(self, k: int, t: Token, c: Command) -> bool:
        """Whether `t` is the text `c` of text `k` finds on its stdin and that text is `said` (`walk._Prints`)."""
        return c.stdin is not None and c.stdin.span is not None and c.stdin.span[0] == t.span[0] and self.line.prints.said(k, c)

    def _tier(self, k: int, base: int, t: Token, c: Command, w: int | None, contact: bool, kept: bool
              ) -> Callable[[Kind, Span], Tier]:
        """The tier of what stands in word `w` of `c`: a contact throughout in a contact word, a redirection's or a
        mention tool's, unless `c` is aside or the word is only said (`_said`); else by its field (`_contact`)."""
        aside = not contact and c.index in self.line.prints.aside(k)
        if contact or not aside and (w is None or c.name in MENTION_TOOLS):
            said = not contact and (self._said(k, t, c) if w is None else self.line.prints.said(k, c))
            return _all(Tier.MENTION if said else Tier.CONTACT)
        field = None if aside or w is None else functools.partial(self._contact, k, base, t, c, w)
        typed, lowest = None if kept else self.typed, self.lowest if aside else Tier.MENTION
        return lambda kind, span: Tier.CONTACT if field is not None and field(kind, span) \
            or typed is not None and typed.quoted(kind, span) else lowest

    def _contact(self, k: int, base: int, t: Token, c: Command, w: int, kind: Kind, span: Span) -> bool:
        """Whether a candidate at `span` of the line is in a contact position of word `w` of `c` as bash makes it. One
        that stands nowhere in that word is, and so is all of a program or a command line given inline (`_inline`)."""
        if kind is Kind.DEVICE:
            return True
        made, start = unquote(t.text), self.made(t)
        if start is None:
            written = self.line.text[span[0]:span[1]]
            places = _spans(re.finditer(re.escape(written.rstrip(_GLUED) or written), made))
        else:
            start += base
            places = [(span[0] - start, min(span[1] - start, len(made)))]
        if not places or not 0 <= places[0][0] < places[0][1] or w in self.inline(k, c.index):
            return True
        arg = self.line.arg(k, c, w)
        if arg is not None and arg.slot is not None and arg.slot.kind == "url":
            places = [(s, e) for s, e in places if _PAST_BASE.match(made, 0, s) is None]
        text, fed = arg is not None and is_text(arg), self._fed(k, self.line.part(k), c)
        return any(self._field(c, w, made, s, e, text, kind is Kind.URL, fed) for s, e in places)

    def _fed(self, k: int, part: Text, c: Command) -> bool:
        """Whether what `c` prints goes down its pipes to a command that takes targets or a program on its stdin: a list
        reader, a shell, an interpreter, one that execs what it is given. A pipe no command of the text reads counts."""
        for _ in part.commands:
            if c.pipe is None:
                return False
            reader = self.line.prints.feeds(k).get(c.index)
            if reader is None:
                return True
            c = part.commands[reader]
            if c.through or c.likely or c.name in LIST_READERS or language(c.name) is not None:
                return True
        return False

    def _field(self, c: Command, word: int, made: str, start: int, end: int, kept: bool, url: bool, fed: bool) -> bool:
        """Whether `made[start:end]`, of word `word` of `c` as bash makes it, is a contact position: a host-shaped field of
        the word or of its piece. `kept`: its tool keeps the word as text."""
        if kept:
            return False
        # a word another command may read again as a line: the quotes and brackets in it end a piece too
        unknown = fed or word == c.word or bool(c.through) or word > c.word and _reference(c.words[c.word].text)
        piece = _SENT_PIECE_END if unknown or word > c.word and c.name in SENDERS else _PIECE_END
        if piece is _PIECE_END:
            if not any(map(str.isspace, made)):
                return _host_field(made, start, end, url)
            if word > c.word and c.name not in _LINE_WORDS:
                return False
        first = next((k for k in range(start, 0, -1) if piece.match(made, k - 1)), 0)
        ends = piece.search(made, end)
        last = len(made) if ends is None else ends.start()
        return _host_field(made[first:last], start - first, end - first, url)


# What may prefix a docstring's quotes, and a code line that ends a definition's header (`def f(…):`, `class A(B):`,
# the `) -> int:` of a header over several lines): the statement after it is the definition's first.
_DOC_PREFIXES = ("", "r", "R", "u", "U")
_HEADER = re.compile(r"(?:^(?:async\s+)?(?:def|class)\b.*|\)\s*(?:->.*)?):\Z")
_TRAILING_COMMENT = re.compile(r"\s+#.*\Z")


def _docstring(text: str, start: int, end: int) -> bool:
    """Whether string literal `text[start:end]` is a docstring, which no program reads as data: triple-quoted, alone on
    its lines, the first statement of the source or of a definition (`_HEADER` ends the code line before it)."""
    if text[start:start + 3] not in ('"""', "'''"):
        return False
    opens = text.rfind("\n", 0, start) + 1
    if text[opens:start].strip() not in _DOC_PREFIXES:
        return False
    closes = text.find("\n", end)
    after = text[end:None if closes < 0 else closes].strip()
    if after and not after.startswith("#"):
        return False
    code = [ln for ln in (_TRAILING_COMMENT.sub("", ln).strip() for ln in text[:opens].splitlines())
            if ln and not ln.startswith("#")]
    return not code or _HEADER.search(code[-1]) is not None


# What opens a comment in a program's source, whose language the reader is not told: at a line's start or after a blank,
# `#`, `/*`, and `//` before a blank or the line's end. What a language reads as a word there is a mention (KL-1).
_COMMENT = re.compile(r"(?:^|(?<=[ \t]))(?:#|//(?=[ \t]|$)|/\*)", re.MULTILINE)
# A preprocessor's directive, whose `#` opens no comment (`#define H "10.0.0.5"`, `#include "x.h"`).
_DIRECTIVE = re.compile(r"#(?:define|undef|include|import|if|ifdef|ifndef|elif|else|endif|pragma|error|warning|line)\b")


def _holding(spans: list[Span], at: int) -> Span | None:
    """The span of `spans` (sorted, none inside another) that holds offset `at`, None when none does."""
    k = bisect.bisect_right(spans, at, key=lambda span: span[0]) - 1
    return spans[k] if k >= 0 and at < spans[k][1] else None


def _owned(text: str) -> tuple[list[Span], list[Span]]:
    """(the string literals, the comments) of program source `text`, whichever opens first owning what it holds: a quote
    in a comment opens no literal. The `#!` line that opens the source and a directive (`_DIRECTIVE`) are no comment."""
    literals: list[Span] = []
    comments: list[Span] = []
    pos = 0
    com = _COMMENT.search(text)
    while True:
        lit = STRING_LIT.search(text, pos)
        while com is not None and (com.start() < pos or not com.start() and text.startswith("#!")
                                   or _DIRECTIVE.match(text, com.start())):
            com = _COMMENT.search(text, max(pos, com.end()))
        if com is not None and (lit is None or com.start() < lit.start()):
            k = text.find("*/" if com.group() == "/*" else "\n", com.end())
            comments.append((com.start(), len(text) if k < 0 else k + 2 if com.group() == "/*" else k))
            pos = comments[-1][1]
        elif lit is not None:
            literals.append(lit.span())
            pos = lit.end()
        else:
            return literals, comments


class _Literal:
    """The tiers of a program's source, by its comments and string literals (`_owned`, ADR-0040). Text outside both is a
    contact: a language that takes bare words as strings (PowerShell, Tcl) may hand a program one as its argument."""

    def __init__(self, line: Line) -> None:
        self.text = line.text
        spans, comments = _owned(self.text)
        docstrings = {s for s in spans if _docstring(self.text, *s)}
        self.literals = [s for s in spans if s not in docstrings]
        self.quiet = sorted([*docstrings, *comments])

    def tier(self, kind: Kind, span: Span) -> Tier:
        """The tier of a candidate of kind `kind` at `span` of the source."""
        contact = kind is Kind.DEVICE or self.quoted(kind, span) \
            or _holding(self.literals, span[0]) is None and _holding(self.quiet, span[0]) is None
        return Tier.CONTACT if contact else Tier.MENTION

    def quoted(self, kind: Kind, span: Span) -> bool:
        """Whether a candidate is in a contact position of a string literal that is no docstring: any URL, address or
        UNC path but what a request says (`_said`); a name or decoded text that is a field of a literal without blanks."""
        start, end = span
        if (literal := _holding(self.literals, start)) is None or _said(self.text, start):
            return False
        if kind not in (Kind.NAME, Kind.DECODED):
            return True
        opens, closes = literal
        quote = 3 if self.text[opens:opens + 3] in ('"""', "'''") else 1
        body, at = self.text[opens + quote:closes - quote], start - opens - quote
        return not any(map(str.isspace, body)) and _host_field(body, at, end - opens - quote, False)


def _all(tier: Tier) -> Callable[[Kind, Span], Tier]:
    """The tier of a piece all of which has `tier`."""
    return lambda _kind, _span: tier


def _pieces(line: Line, reader: Reader) -> Iterator[_Piece]:
    """The pieces of `line` read as `reader` reads it: of a line read as commands those of its texts (`_Words`); else
    the text whole, a contact in content, by its comments and string literals in a program's source (`_Literal`)."""
    if reader in _SHELL_READ:
        return _Words(line, reader).text()
    tier = _Literal(line).tier if reader is Reader.PROGRAM else _all(Tier.CONTACT)
    return iter((_Piece((0, len(line.text)), tier),))


type Named = tuple[_Addresses, list[str]]                # addresses and networks, and names


class Contact(NamedTuple):
    """What a command of a line reaches (`_contacts`)."""
    text: int                  # which text of the line holds the command (`Line.texts`)
    command: int | None        # which command of that text it is; None where none holds what is reached (a program's
                               # source, a file's content)
    own: int | None            # the line's own command that is it or holds it; None where it is given the whole line,
                               # as on one that is not read as bash reads it or that leaves a quote open
    ips: _Addresses            # its contacts
    hosts: list[str]
    unread: bool               # it contacts what the line does not spell and nothing traces, or a payload is not read
                               # (`roles.UNREAD`)
    taken: Named               # those of `ips` and `hosts` that stand where a command takes its host, all where none
                               # does: a name in its other words is a realm or a login's (`getTGT.py corp.lab/u -dc-ip h`)


class Found(NamedTuple):
    """What a line names for the scope check (`found`), by its tier (`Tier`)."""
    contacts: tuple[Contact, ...]      # what its commands reach
    ips: _Addresses            # the addresses and networks it names, but those named aside alone
    hosts: list[str]           # the names it names, but those named aside alone
    reached: Named             # the contacts: `ips` and `hosts` less the mentions
    random: str                # `<tool> <option>` of a tool told to pick its targets at random, or ""
    named: Named               # the mentions: what no contact position names, and what it names where an address is
                               # another machine's (`_NOTED`)
    linked: Named              # what a URL or a `/dev/tcp` path names aside, and no other position
    aside: Named               # what the other text set aside names, and no other position


def _contacts(line: Line, reached: Iterable[Candidate], reader: Reader, env: Env | None, tlds: set[str]
              ) -> tuple[Contact, ...]:
    """What each command of `line` reaches (`reached`: the candidates in a contact position), if anything: what it names
    there, and what a variable it names there holds, read as an argument (`T=10.0.0.1; ./login.sh $T`)."""
    held: dict[tuple[int, int | None], list[Candidate]] = {}
    for c in reached:
        held.setdefault((c.place.text, c.place.command), []).append(c)
    whole = reader not in (Reader.EXEC, Reader.SCRIPT) or line.itself.open
    trace = Trace.fixed({}) if env is None else line.env(env)
    out: list[Contact] = []
    for (text, k), cs in held.items():
        got = _assemble(line, tuple(cs), reader, env, tlds)
        # the name of a file it writes reaches nothing (`> $h.txt`; the host of a `/dev/tcp` there is a reference of its own)
        written = [r.span for r in line.part(text).commands[k].redirections if r.op in WRITE_REDIRS] if k is not None else []
        values = (trace.values(c.value, c.place.at) or () for c in cs if c.kind is Kind.VARIABLE
                  and (c.place.span is None or _holding(written, c.place.span[0]) is None))
        for v in dict.fromkeys(v for vals in values for v in vals if _SHAPED.search(v)):
            word = line.of(f"x {shlex.quote(v)}")
            at = tuple(c for c in word.candidates(Reader.SCRIPT) if c.tier is Tier.CONTACT)
            got.join(_assemble(word, at, Reader.SCRIPT, {}, tlds))
        if got.ips or got.hosts or got.unread:
            at = tuple(c for c in cs if c.kind is Kind.REFERENCE or c.kind in _WRITTEN) if k is not None else ()
            to = _assemble(line, at, reader, env, tlds)
            to = to if to.ips or to.hosts or to.unread else got
            out.append(Contact(text, k, None if whole or k is None and not text else line.own(text, k),
                               got.ips, got.hosts, got.unread, (to.ips, to.hosts)))
    return tuple(out)


def found(line: Line, reader: Reader, env: Env | None, tlds: set[str]) -> Found:
    """All the scope check reads of `line`, read as `reader` reads it: its candidates sorted by the tier of their place,
    each destination named in the highest tier that holds it. `env`, `tlds`: as `assembled`."""
    spoken: list[Candidate] = []                         # those in no text set aside
    reached: list[Candidate] = []
    apart: tuple[list[Candidate], ...] = ([], [], [])    # the mentions, those a URL names aside, the others aside
    # what a variable holds is a mention where its every use is; whoever sources a script or types the next line uses it too
    quiet = unreached(line) if reader is Reader.EXEC else {}
    for c in line.candidates(reader):
        at = Tier.CONTACT if c.skipped and c.skipped not in _NOTED else c.tier
        if at is Tier.CONTACT and c.place.span is not None and _holding(quiet.get(c.place.text, []), c.place.span[0]) is not None:
            at = Tier.MENTION
        if at is not Tier.ASIDE:
            spoken.append(c)
        if at is Tier.CONTACT or c.skipped:
            reached.append(c)
        if at is not Tier.CONTACT or c.skipped in _NOTED:
            lower = 0 if at is not Tier.ASIDE else 1 if c.kind in (Kind.URL, Kind.DEVICE, Kind.REFERENCE) else 2
            apart[lower].append(replace(c, skipped=""))
    said = _assemble(line, tuple(spoken), reader, env, tlds)
    held = _assemble(line, tuple(reached), reader, env, tlds) if any(apart) else said
    seen = set(held.seen)
    named: list[Named] = []
    for low in (_assemble(line, tuple(cs), reader, env, tlds) for cs in apart):
        named.append(([(tok, net) for tok, net in low.ips if tok not in seen], [h for h in low.hosts if h not in seen]))
        seen |= low.seen
    random = next((c.value for c in line.candidates(reader) if c.kind is Kind.RANDOM), "")
    mentions = {tok for tok, _net in named[0][0]}.union(named[0][1])
    contacts = [(tok, net) for tok, net in said.ips if tok not in mentions], [h for h in said.hosts if h not in mentions]
    return Found(_contacts(line, reached, reader, env, tlds), said.ips, said.hosts, contacts, random, *named)
