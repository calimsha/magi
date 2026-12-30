"""The endpoints that the operator's documents, the target's source code or a served API description name, as lines of
`LINE`. A pipeline's listing writes such lines too (`exec/programs/crawl.jq`), and a probe reads all of them alike.

This module only turns text into lines: no model reads the text, no request is made for it, and no reference out of a
document is followed. It never reads a header, a cookie, an authorisation block or a script.

A value is the one the source gives, else a neutral one. It is always neutral where its name is a secret's or the
detector flags it. The host is the one the document's directory is named after, else the one its URL or server names,
else the scope's only host; a served description's is the origin it was served from. What cannot be requested, still
reads as a secret or is over a bound becomes a line whose `state` says why, and so does a document whose reading
fails."""
from __future__ import annotations

import json
import os
import re
import stat
from collections import Counter
from collections.abc import Iterable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from datetime import date
from pathlib import Path
from typing import Any, Final, NamedTuple
from urllib.parse import quote, unquote, unquote_plus, urljoin, urlsplit

from magi import yamlio
from magi.addresses import host_of
from magi.redaction import looks_like_secret, looks_like_secret_key, redact_secret_text
from magi.state import artifacts as SA

from .layout import BRIEF_FILE, ENDPOINTS_DIR

# the columns, told at `Line`; `status` and `length` are a reply's
LINE = ("host", "origin", "method", "path", "query", "params", "data", "seen", "from", "status", "length", "state")
PLACED = re.compile(r"(cookie|header):(.+)")       # a parameter that stands in none of the path, the query and the body
PARAMETER = re.compile(r"\{([A-Za-z0-9_.-]{1,64})=([^{}/]*)\}")
METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE")
FILES, BYTES, LINES = 64, 4 << 20, 2000     # the documents read, the bytes of one, a table's `known` lines
STEPS = 500_000             # the parameters, members, values and stretches of text one document is read for
SHOWN = 200                 # the characters kept of a path left out, and of a served description's URL
LINE_CHARS = 8000           # the characters of a request a line holds: a longer one is left out, and no probe sends it
UNREADABLE: Final = "left out: unreadable"
SECRET: Final = "left out: reads as a secret"
URL_SECRET: Final = SECRET.replace(" ", "%20")      # as a URL spells it: one that holds it can be asked of no server
OVER: Final = "left out: over the bound"
TOO_LARGE: Final = "left out: file too large"
TOO_MANY: Final = "left out: too many files"
NO_HOST: Final = "tied to no host"
NO_ROUTE: Final = "reads as no route"
_NEUTRAL: Final[Mapping[str, Any]] = {"integer": 1, "number": 1, "boolean": True, "array": [], "object": {}}   # else "1"
_PORT_OF = {"http": 80, "https": 443}


def as_sent(path: str) -> str:
    """`path` as the base request sends it: each parameter its value."""
    return PARAMETER.sub(r"\2", path)


def json_body(data: str) -> dict[str, Any] | None:
    """The JSON object the body `data` is; None for a form, and for text that opens as an object and is none."""
    try:
        body = json.loads(data) if data.startswith("{") else None
    except (ValueError, RecursionError):
        return None
    return body if isinstance(body, dict) else None


_OPERATION = re.compile(r"\s*(query|mutation|subscription)\s+([_A-Za-z][_0-9A-Za-z]*)\s*[({@]")


def operation(line: Mapping[str, str]) -> str:
    """The kind and the name of the GraphQL operation that `line` asks in its body or its query; "" where it asks
    none."""
    given = next((text for text in (_said((json_body(line["data"]) or {}).get("query")), *(
        unquote_plus(value) for name, _, value in (piece.partition("=") for piece in line["query"].split("&")) if name == "query"))
        if text), "")
    return " ".join(m.groups()) if (m := _OPERATION.match(given)) else ""


def compact(body: Mapping[str, Any]) -> str:
    """The JSON object `body` as a line's `data` holds it. ValueError for a number JSON has no spelling of."""
    return json.dumps(body, separators=(",", ":"), allow_nan=False)


class Line(NamedTuple):
    """One line of a known table: the columns of `LINE` but a reply's. Method, path, query and data are the base
    request."""
    host: str = ""
    origin: str = ""        # "" where the source names no scheme and port
    method: str = ""
    path: str = ""          # a parameter is `{name=value}` (`PARAMETER`); any other brace is percent-encoded
    query: str = ""
    # every parameter's name, sorted, joined by commas; `cookie:`, `header:` and `variables.` (GraphQL) say where one is,
    # and a name found nowhere in the request is a crawled form's field, sent empty
    params: str = ""
    data: str = ""          # the body: a compact JSON object in ASCII, or a form, which never opens with `{`
    seen: str = ""          # every way the line was seen, sorted, joined by commas
    found: str = ""         # the column `from`: where a reader looks it up
    state: str = SA.KNOWN   # `known`, `upload`, or `left out:` and why


COLUMNS = (*LINE[:9], "state")


class Read(NamedTuple):
    """What one reading gave."""
    lines: tuple[Line, ...]
    unplaced: Mapping[str, int]     # why -> how many items no table takes


class Document(NamedTuple):
    """A document of the engagement's directory."""
    name: str               # its path there, on one line
    placed: str | None      # the host its directory is named after
    text: str
    why: str = ""           # why it was not read


def documents(eng_dir: Path) -> Iterator[Document]:
    """The documents the operator left: the section `## Endpoints` of `brief.md`, then the files of `endpoints/` and of
    each `endpoints/<host>/` by name. A link is not followed: it reads as a file that cannot be read."""
    top, found = Path(eng_dir) / ENDPOINTS_DIR, []
    for entry in _entries(top):
        if entry.is_dir(follow_symlinks=False):
            found += [(f"{ENDPOINTS_DIR}/{entry.name}/{x.name}", host_of(entry.name)) for x in _entries(Path(entry.path))
                      if not x.is_dir(follow_symlinks=False)]
        else:
            found.append((f"{ENDPOINTS_DIR}/{entry.name}", None))
    brief = [(BRIEF_FILE, None)] if (Path(eng_dir) / BRIEF_FILE).is_file() else []
    for n, (name, placed) in enumerate([*brief, *sorted(found, key=lambda x: x[0])]):
        text, why = _text(Path(eng_dir) / name) if n < FILES else ("", TOO_MANY)
        if name == BRIEF_FILE and not why and not (text := _section(text)):
            continue
        yield Document(SA.field(name), placed, text, why)


def _section(brief: str) -> str:
    """`brief` with every line blank but those from a heading `Endpoints` to the next line that opens with `#`, so that
    lines keep their numbers. "" where it has no such heading outside a comment."""
    lines, held = [], False
    for line in _uncommented(brief).split("\n"):
        if line.lstrip().startswith("#"):
            held = line.strip(" \t\r#").casefold() == "endpoints"
        lines.append(line if held else "")
    return "\n".join(lines) if any(lines) else ""


def _uncommented(text: str) -> str:
    """`text` with each line's part of a comment replaced by `_MARK`, which no route holds."""
    return _COMMENT.sub(lambda m: "\n".join([_MARK] * (m[0].count("\n") + 1)), text)


def _entries(directory: Path) -> list[os.DirEntry[str]]:
    """What `directory` holds but its dot files; nothing where it is no directory or cannot be listed."""
    if directory.is_symlink() or not directory.is_dir():
        return []
    try:
        with os.scandir(directory) as entries:
            return [e for e in entries if not e.name.startswith(".")]
    except OSError:
        return []


def _text(path: Path) -> tuple[str, str]:
    """(the text of file `path`, why it was not read): a regular file, no link followed, of `BYTES` at most."""
    try:
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as f:
            raw = f.read(BYTES + 1) if stat.S_ISREG(os.fstat(f.fileno()).st_mode) else None
        if raw is None:
            return "", UNREADABLE
        return ("", TOO_LARGE) if len(raw) > BYTES else (raw.decode("utf-8-sig"), "")
    except (OSError, UnicodeDecodeError):
        return "", UNREADABLE


def read(document: Document, only: str | None = None) -> Read:
    """The endpoints `document` names; `only`: the scope's one host, when it has one."""
    r, why = _Reader("document", document.name, placed=document.placed, only=only), document.why
    if not why:
        try:
            r.document(document.text, structured=document.name.endswith((".json", ".yaml", ".yml")))
        except ValueError:
            why = UNREADABLE
        if not r.lines and r.unplaced.keys() <= {NO_ROUTE} and document.name != BRIEF_FILE:
            why = UNREADABLE                        # a file the operator left for its endpoints, and none was read
    if why:
        r.left(r.tie(), why)
    return r.result()


def described(url: str, text: str) -> Read:
    """The endpoints of the API description or the GraphQL schema `text` served at `url`, the URL of the request that
    got it. No line for any other text. ValueError for one that names itself a description and cannot be read."""
    r = _Reader("described", redact_secret_text(url.partition("?")[0].partition("#")[0])[:SHOWN], served=url)
    with r.reading():
        if text.lstrip()[:1] != "<" and ("paths" in text and ("openapi" in text or "swagger" in text) or '"__schema"' in text):
            doc = _map(_parsed(text))
            if _describes(doc):
                r.openapi(doc)
            else:
                r.graphql(url, _map(_map(doc.get("data")).get("__schema")))
    return r.result()


def routes(repository: str, components: Iterable[Mapping], hosts: Sequence[str]) -> Read:
    """The entry points of `repository`'s `components` whose name is `METHOD /path`, on each of `hosts`, the targets
    that run the code."""
    r = _Reader("source", repository, served="")
    for c in components:
        for e in c.get("entrypoints") or ():
            r.route(e["name"], f"{repository}: {e.get('ref') or c['path']}")
    got = r.result()
    return got._replace(lines=tuple(line._replace(host=host) for host in hosts for line in got.lines))


def tables(got: Read) -> dict[tuple[str, str], bytes]:
    """The known tables of a reading, by host and port (`SA.ANY` for the lines that name no origin). A request named
    twice is one line; one past the `LINES`th of its table is left out."""
    held: dict[tuple[str, str], dict[object, Line]] = {}
    for n, line in enumerate(got.lines):
        table = held.setdefault((line.host, _port(line.origin)), {})
        table.setdefault(line._replace(found="") if line.state in SA.READ else n, line)
    out = {}
    for place, lines in held.items():
        known = [line for line in lines.values() if line.state in SA.READ]
        rows = [*known[:LINES], *(line._replace(state=OVER) for line in known[LINES:]),
                *(line for line in lines.values() if line.state not in SA.READ)]
        text = sorted("\t".join(map(SA.field, line)) for line in rows)
        out[place] = "\n".join(["\t".join(COLUMNS), *text, ""]).encode()
    return out


def _port(origin: str) -> str:
    if not origin:
        return SA.ANY
    u = urlsplit(origin)
    return str(u.port or _PORT_OF[u.scheme])


# ------------------------------------------------------------------------------------------------- the grammars

_SLOT = re.compile(r"\{(?P<brace>[A-Za-z0-9_.-]{1,64})(?:=(?P<value>[^{}/]*))?\}|(?<=/):(?P<colon>[A-Za-z_][A-Za-z0-9_]{0,63})"
                   r"|<(?:[A-Za-z_]+:)?(?P<angle>[A-Za-z0-9_.-]{1,64})>")
_ROUTE = re.compile(rf"(?:(?:[-*]|\d+\.)[ \t]+)?(?P<quotes>`*)(?:(?P<method>{'|'.join(METHODS)})[ \t]+"
                    r"(?P<target>https?://[^\s`]+|/[^\s`]*)(?:[ \t]+(?P<data>\S.*))?|(?P<url>https?://[^\s`]+))(?P=quotes)")
_COMMENT = re.compile(r"<!--.*?(?:-->|\Z)", re.DOTALL)
_MARK = " <!---->"
_FORM = re.compile(r"[^\s=&]+=[^\s&]*(?:&[^\s=&]+=[^\s&]*)*")
_AUTHORITY = re.compile(r"^(?:https?:)?//[^/]*")
_VARIABLE = re.compile(r"\{\{([^{}]*)\}\}")            # of a Postman collection
_OPENS = re.compile(rf"(?:https?://)?{_VARIABLE.pattern}[^/]*")
_PATH_SAFE = "/%:@!$&'()*+,;=~"
_DATA = re.compile(r'\s*(?:\{|\[\s*[{"]|<[?!][A-Za-z])')      # how JSON and markup open; a link opens with `[` too
_GRAPH_NAME = re.compile(r"[_A-Za-z][_0-9A-Za-z]{0,127}")
_GRAPH_NEUTRAL: Final[Mapping[str, Any]] = {"Int": 1, "Float": 1, "Boolean": True}        # else "1"
_SCALARS = (str, int, float, bytes, date)


def _parsed(text: str) -> Any:
    """What `text` holds as JSON or as YAML. It raises what the parser does; markup is neither, and does not parse."""
    return json.loads(text) if text.lstrip()[:1] in ("{", "[", "<") else yamlio.load(text)


def _said(value: Any, neutral: str = "") -> str:
    """The text of a scalar, `neutral` for anything else: the aliases of a YAML document share what they name, so the
    text of a list that a few hundred bytes write may have no end."""
    return str(value) if isinstance(value, _SCALARS) else neutral


def _describes(doc: Mapping) -> bool:
    return isinstance(doc.get("paths"), dict) and ("openapi" in doc or "swagger" in doc)


def _map(value: Any) -> dict:
    return value if isinstance(value, dict) else {}


def _list(value: Any) -> list:
    return value if isinstance(value, list) else []


def _first(value: Any) -> Any:
    """The first of a list, the `value` of the first of a mapping of examples; None for nothing."""
    if isinstance(value, dict):
        return _map(next(iter(value.values()), None)).get("value")
    return next(iter(_list(value)), None)


def _graph_name(held: Mapping) -> str:
    """The `name` of a part of a GraphQL schema. ValueError for one GraphQL has not."""
    if not _GRAPH_NAME.fullmatch(name := _said(held.get("name"))):
        raise ValueError("no name of GraphQL")
    return name


def _neutral(declared: Any) -> Any:
    """The neutral value of a member of a JSON body of the type its schema declares (the first that is not `null`)."""
    named = next((t for t in _list(declared) if t != "null"), None) if isinstance(declared, list) else declared
    return _NEUTRAL.get(_said(named), "1")


def _word(value: Any) -> str:
    """`value` as a path, a query or a form spells it: the first of a list; `1` for one with no spelling there."""
    if isinstance(value, list):
        return _word(value[0]) if value else "1"
    if isinstance(value, bool):
        return str(value).lower()
    return _said(value) or "1"


def _pairs(text: str) -> list[tuple[str, str | None]]:
    """The (name, value) pairs of a query string or a form; a value that only holds a parameter's place is none."""
    split = [piece.partition("=") for piece in text.split("&") if piece]
    return [(unquote_plus(name), None if _SLOT.fullmatch(value) else unquote_plus(value)) for name, _, value in split]


class _Spent(Exception):
    """The document was read for `STEPS` steps."""


class _Reader:
    """One text, read into lines. `placed`: the host its directory is named after; `only`: the scope's one host;
    `served`: the URL of a served description, "" for a route of the source code, whose host the caller gives."""

    def __init__(self, seen: str, name: str, *, placed: str | None = None, only: str | None = None,
                 served: str | None = None) -> None:
        self.seen, self.name, self.placed, self.only, self.served = seen, name, placed, only, served
        self.lines: list[Line] = []
        self.unplaced: Counter[str] = Counter()
        self.steps = STEPS
        self.root: dict = {}
        self.variables: dict[str, str] = {}
        self.types: dict[str, dict] = {}

    def result(self) -> Read:
        return Read(tuple(self.lines), dict(self.unplaced))

    def spend(self, text: str = "") -> None:
        self.steps -= 1 + len(text) // 64
        if self.steps < 0:
            raise _Spent

    # -- the host

    def tie(self, url: str = "") -> tuple[str, str] | None:
        """(the host, the origin) of a line whose URL or server is `url`, None for a line tied to no host. ValueError
        for a URL whose authority is none."""
        if self.served == "":
            return "", ""
        u = urlsplit(self.served or url)
        named, scheme, port = host_of(u.netloc) if u.netloc else None, u.scheme.lower(), u.port
        if u.netloc and named is None:
            raise ValueError("an authority that names no host")
        host = self.placed or named or self.only
        if host is None:
            return None
        if named is None or scheme not in _PORT_OF:
            return host, ""
        return host, f"{scheme}://{f'[{host}]' if ':' in host else host}" + (
            f":{port}" if port not in (None, _PORT_OF[scheme]) else "")

    # -- a line

    def left(self, at: tuple[str, str] | None, why: str, method: str = "", path: str = "", found: str = "") -> None:
        """Leave an item out: a line of its host's table that says `why`, or a count where it is tied to no host. The
        path is shown redacted."""
        if at is None:
            self.unplaced[why] += 1
        else:
            shown = redact_secret_text(path.partition("?")[0])[:SHOWN]
            self.lines.append(Line(*at, method, shown, seen=self.seen, found=redact_secret_text(found or self.name), state=why))

    def unread(self, url: str, method: str, path: str, found: str = "") -> None:
        """A request of server `url` that cannot be made."""
        try:
            at = self.tie(url)
        except ValueError:
            at = self.tie()
        self.left(at, UNREADABLE, method, path, found)

    def add(self, url: str, method: str, path: str, found: str = "", *, query: Iterable[tuple[str, Any]] = (),
            body: Mapping[str, Any] | None = None, form: Iterable[tuple[str, Any]] = (),
            values: Mapping[str, Any] | None = None, state: str = SA.KNOWN, names: Iterable[str] | None = None) -> None:
        """Add the request `method path` of server `url`, each value as the source gives it. `values` are those of the
        path's parameters; `names`, when given, replaces the parameter names that the request shows."""
        self.spend(path)
        try:
            at = self.tie(url)
        except ValueError:
            return self.unread(url, method, path, found)
        if at is None:
            return self.left(at, NO_HOST)
        try:
            line = self.request(method, path, query, body, form, values or {})
        except (ValueError, RecursionError):
            return self.left(at, UNREADABLE, method, path, found)
        if names is not None:
            line = line._replace(params=",".join(sorted(names)))
        if any(map(looks_like_secret, (line.path, line.query, line.data, line.params))):
            return self.left(at, SECRET, method, found=found)
        if sum(map(len, line)) > LINE_CHARS:
            return self.left(at, OVER, method, path, found)
        host, origin = at
        self.lines.append(line._replace(host=host, origin=origin, seen=self.seen, state=state,
                                        found=redact_secret_text(found or self.name)))

    def request(self, method: str, path: str, query: Iterable[tuple[str, Any]], body: Mapping[str, Any] | None,
                form: Iterable[tuple[str, Any]], values: Mapping[str, Any]) -> Line:
        """The line of one request. ValueError for one that cannot be made: a brace that closes no parameter, text that
        is no Unicode."""
        names: set[str] = set()

        def literal(text: str) -> str:
            if not {"{", "}"}.isdisjoint(text):
                raise ValueError("a brace that is no parameter's")
            return quote(text, safe=_PATH_SAFE)

        def pairs(given: Iterable[tuple[str, Any]]) -> str:
            spelled = [(quote(str(name), safe=""), quote(_word(self.value(str(name), value)), safe="")) for name, value in given]
            names.update(name for name, _ in spelled)
            return "&".join(f"{name}={value}" for name, value in spelled)

        out, at, path = [], 0, "/" + path.lstrip("/")
        for m in _SLOT.finditer(path):
            name = m["brace"] or m["colon"] or m["angle"]
            names.add(name)
            value = _word(self.value(name, values.get(name, unquote(m["value"] or ""))))
            out += [literal(path[at:m.start()]), f"{{{name}={quote(value, safe='')}}}"]
            at = m.end()
        out.append(literal(path[at:]))
        asked, data = pairs(query), pairs(form)
        if body is not None:
            names.update(quote(name, safe="") for name in body)
            data = compact({name: self.value(name, value) for name, value in body.items()})
        return Line(method=method, path="".join(out), query=asked, params=",".join(sorted(names)), data=data)

    def value(self, name: str, given: Any) -> Any:
        """The value of parameter or member `name`: the one `given`, or the neutral one of its type where the name is a
        secret's or the detector flags the value. What a member holds is read the same way."""
        self.spend(name)
        if looks_like_secret_key(name):
            return _like(given)
        if isinstance(given, dict):
            return {str(key): self.value(str(key), held) for key, held in given.items()}
        if isinstance(given, list):
            return [self.value(name, held) for held in given]
        if given is None or isinstance(given, bool):
            return given
        text = _said(given, "1")
        self.spend(text)
        if looks_like_secret(text):
            return _like(given)
        return given if isinstance(given, (int, float)) else text          # YAML reads a date as one

    # -- a document

    @contextmanager
    def reading(self) -> Iterator[None]:
        """Read one document. Past its `STEPS`, what was read stands and a line says there was more. On any other
        failure nothing of it is kept, and a ValueError is raised."""
        try:
            yield
        except _Spent:
            self.left(self.lines[-1][:2] if self.lines else self.tie(), OVER)
        except Exception as e:
            self.lines.clear()
            self.unplaced.clear()
            raise ValueError("it does not parse") from e

    def document(self, text: str, *, structured: bool) -> None:
        """Read a document of the operator's by what it holds; `structured`: its name says JSON or YAML. ValueError for
        one that cannot be read, and for a mapping or a list of a format the reader does not know."""
        with self.reading():
            held = _parsed(text) if structured or _DATA.match(text) else None
            doc = _map(held)
            if _describes(doc):
                self.openapi(doc)
            elif isinstance(doc.get("item"), list) and "postman" in _said(_map(doc.get("info")).get("schema")):
                self.postman(doc)
            elif isinstance(held, (dict, list)):
                raise ValueError("a format the reader does not know")
            else:
                for n, line in enumerate(_uncommented(text).split("\n"), 1):
                    self.spend(line)
                    if not self.route(line, f"{self.name}:{n}") and (
                            line.replace(_MARK, "").strip(" \t\r`")[:1] not in ("", "#")):
                        self.unplaced[NO_ROUTE] += 1

    def route(self, text: str, found: str) -> bool:
        """Add the request `text` is, the whole of it `METHOD target [data]` or one URL. False for any other text."""
        if (m := _ROUTE.fullmatch(text.strip())) is None:
            return False
        data = m["data"] or ""
        body, form = json_body(data), _pairs(data) if _FORM.fullmatch(data) else ()
        if data and body is None and not form:
            return False
        where, _, asked = (m["target"] or m["url"]).partition("#")[0].partition("?")
        url, path = ("", where) if where.startswith("/") else (where, _AUTHORITY.sub("", where))
        self.add(url, m["method"] or "GET", path, found, query=_pairs(asked), body=body, form=form)
        return True

    # -- OpenAPI and Swagger

    def openapi(self, doc: dict) -> None:
        self.root = doc
        url, prefix = self.server(doc)
        for path, raw in doc["paths"].items():
            if str(path).startswith("x-"):
                continue
            where, _, asked = str(path).partition("?")
            full, item = f"{prefix.rstrip('/')}/{where.lstrip('/')}", self.ref(raw)
            self.spend(full)
            if not item:
                self.unread(url, "", full)          # kept elsewhere, which nothing fetches
            for method in METHODS:
                if isinstance(operation := item.get(method.lower()), dict):
                    parts = self.operation(_list(item.get("parameters")), operation)
                    self.add(url, method, full, **{**parts, "query": [*_pairs(asked), *parts["query"]]})

    def server(self, doc: Mapping) -> tuple[str, str]:
        """(the URL, the path prefix) of the first server the description names; a relative one is read against where
        the description is served."""
        if "swagger" in doc:
            scheme, host = next((s for s in map(_said, _list(doc.get("schemes"))) if s in _PORT_OF), ""), _said(doc.get("host"))
            url = (f"{scheme}://{host}" if scheme else f"//{host}") if host else ""
            url += "/" + _said(doc.get("basePath")).lstrip("/")
        else:
            first = _map(_first(_list(doc.get("servers"))))
            named = _map(first.get("variables"))
            url = re.sub(r"\{([^{}]*)\}", lambda m: _word(self.value(m[1], _map(named.get(m[1])).get("default"))),
                         _said(first.get("url")) or "/")
        try:
            url = urljoin(self.served or "", url)
            return url, urlsplit(url).path
        except ValueError:
            return "", ""

    def operation(self, shared: Sequence[Any], operation: Mapping) -> dict[str, Any]:
        """What a request of `operation` holds (`add`): its parameters over the `shared` ones of its path, and its
        body."""
        held: dict[tuple[str, str], dict] = {}
        for raw in (*shared, *_list(operation.get("parameters"))):
            p = self.ref(raw)
            if name := _said(p.get("name")):
                held[name, _said(p.get("in"))] = p
        values, query, form, body, state = {}, [], [], None, SA.KNOWN
        for (name, where), p in held.items():
            given = self.given(p, self.ref(p.get("schema")))
            if where == "path":
                values[name] = given
            elif where == "query":
                query.append((name, given))
            elif where == "formData":
                form.append((name, given))
                state = SA.UPLOAD if p.get("type") == "file" else state
            elif where == "body":
                body = self.members(self.ref(p.get("schema")), {})
        content = {str(kind).partition(";")[0].strip().lower(): self.ref(media)
                   for kind, media in _map(self.ref(operation.get("requestBody")).get("content")).items()}
        if (media := content.get("application/json")) is not None:
            body = self.members(self.ref(media.get("schema")), media)
        elif (media := content.get("application/x-www-form-urlencoded")) is not None:
            form = list(self.members(self.ref(media.get("schema")), media).items())
        elif (media := content.get("multipart/form-data")) is not None:
            form, state = list(self.members(self.ref(media.get("schema")), media).items()), SA.UPLOAD
        return {"values": values, "query": query, "form": form, "body": body, "state": state}

    def members(self, schema: Mapping, media: Mapping) -> dict[str, Any]:
        """The top-level members of a body and their values: an example of the whole body's, else each one's own."""
        whole, properties = _map(self.given(media, schema)), _map(schema.get("properties"))
        out = {}
        for name in dict.fromkeys([*properties, *whole]):
            member = self.ref(properties.get(name))
            given = whole[name] if name in whole else self.given(member)
            out[str(name)] = _neutral(member.get("type")) if given is None or looks_like_secret_key(str(name)) else given
        return out

    def given(self, *holders: Mapping) -> Any:
        """The value the first of `holders` that has one gives: `example`, the first of `examples`, `default`, the first
        of `enum`."""
        for key in ("example", "examples", "default", "enum"):
            for holder in holders:
                got = holder.get(key)
                if (got := _first(got) if key in ("examples", "enum") else got) is not None:
                    return got
        return None

    def ref(self, raw: Any) -> dict:
        """`raw`, or what its local `$ref` names, followed eight deep; {} for a reference to anywhere else."""
        for _ in range(8):
            self.spend()
            if not isinstance(raw, dict) or not isinstance(to := raw.get("$ref"), str):
                return _map(raw)
            if not to.startswith("#/"):
                return {}
            self.spend(to)
            raw = self.root
            for part in to[2:].split("/"):
                part = unquote(part).replace("~1", "/").replace("~0", "~")
                raw = raw.get(part) if isinstance(raw, dict) else _list(raw)[int(part)] if (
                    part.isdecimal() and int(part) < len(_list(raw))) else None
        return {}

    # -- GraphQL

    def graphql(self, asked: str, schema: Mapping) -> None:
        """Add the operations of `schema`, the answer to the request `asked`. A query goes by the method that got the
        schema, a mutation by POST."""
        where, _, question = asked.partition("?")
        path = urlsplit(where).path
        self.types = {_said(t.get("name")): t for t in map(_map, _list(schema.get("types")))}
        for kind in ("query", "mutation"):
            root = self.types.get(_said(_map(schema.get(f"{kind}Type")).get("name")), {})
            for field in map(_map, _list(root.get("fields"))):
                method = "GET" if question and kind == "query" else "POST"
                try:
                    text, given, names = self.asks(kind, field)
                except (ValueError, RecursionError):
                    self.unread(where, method, f"{path}#{_said(field.get('name'))}")
                    continue
                names = [f"variables.{name}" for name in names]
                if method == "GET":
                    self.add(where, method, path, query=[("query", text), ("variables", compact(given))], names=names)
                else:
                    self.add(where, method, path, body={"query": text, "variables": given}, names=names)

    def asks(self, kind: str, field: Mapping) -> tuple[str, dict[str, Any], list[str]]:
        """(the document that asks for `field` alone, the values it must be given, the names of its arguments).
        ValueError for a name GraphQL does not allow and for a type cut short."""
        name = _graph_name(field)
        args = {_graph_name(a): _map(a.get("type")) for a in map(_map, _list(field.get("args")))}
        declared = ", ".join(f"${arg}: {self.spelled(of)}" for arg, of in args.items())
        passed = ", ".join(f"{arg}: ${arg}" for arg in args)
        of = _map(field.get("type"))
        while of.get("ofType"):
            of = _map(of["ofType"])
        self.spelled(of)
        chosen = "{__typename}" if of.get("kind") in ("OBJECT", "INTERFACE", "UNION") else ""
        return (f"{kind} {name}{f'({declared})' if args else ''}{{{name}{f'({passed})' if args else ''}{chosen}}}",
                {arg: self.fitting(of) for arg, of in args.items() if of.get("kind") == "NON_NULL"}, list(args))

    def spelled(self, of: Mapping) -> str:
        """Type `of` as a document writes it."""
        self.spend()
        if of.get("kind") in ("NON_NULL", "LIST"):
            inner = self.spelled(_map(of.get("ofType")))
            return f"{inner}!" if of["kind"] == "NON_NULL" else f"[{inner}]"
        return _graph_name(of)

    def fitting(self, of: Mapping) -> Any:
        """The least value of type `of`: of an input object the fields it must have, of an enumeration its first
        word."""
        self.spend()
        if of.get("kind") == "NON_NULL":
            return self.fitting(_map(of.get("ofType")))
        if of.get("kind") == "LIST":
            return []
        held = self.types.get(name := _graph_name(of), {})
        if of.get("kind") == "ENUM":
            return _graph_name(_map(_first(held.get("enumValues"))))
        if of.get("kind") == "INPUT_OBJECT":
            return {_graph_name(f): self.fitting(kind) for f in map(_map, _list(held.get("inputFields")))
                    if (kind := _map(f.get("type"))).get("kind") == "NON_NULL" and f.get("defaultValue") is None}
        return _GRAPH_NEUTRAL.get(name, "1")

    # -- Postman

    def postman(self, doc: Mapping) -> None:
        self.variables = {_said(v.get("key")): _word(self.value(_said(v.get("key")), v.get("value")))
                          for v in map(_map, _list(doc.get("variable")))}
        items = [_map(x) for x in reversed(doc["item"])]
        while items:
            item = items.pop()
            self.spend()
            items += [_map(x) for x in reversed(_list(item.get("item")))]
            if (request := item.get("request")) is not None:
                self.asked(_map(request) or {"url": request})

    def fill(self, text: Any) -> str:
        """`text` with each variable of the collection its value, one that names another its value too, and a neutral
        one for a variable it does not define."""
        text = _said(text or "")
        for _ in range(3):
            text = _VARIABLE.sub(lambda m: self.variables.get(m[1].strip(), "1"), text)
        return text

    def asked(self, request: Mapping) -> None:
        given, method = request.get("url"), (_said(request.get("method")) or "GET").upper()
        url, path, query = self.place(given)
        values = {_said(v.get("key")): self.fill(v.get("value")) for v in map(_map, _list(_map(given).get("variable")))}
        sent = _map(request.get("body"))
        mode = _said(sent.get("mode"))
        body = json_body(self.fill(sent.get("raw")).strip()) if mode == "raw" else None
        form = self.listed(sent.get(mode)) if mode in ("urlencoded", "formdata") else ()
        uploads = mode == "file" or mode == "formdata" and any(_map(p).get("type") == "file" for p in _list(sent.get(mode)))
        if method in METHODS:
            self.add(url, method, path, query=query, body=body, form=form, values=values,
                     state=SA.UPLOAD if uploads else SA.KNOWN)

    def listed(self, pairs: Any) -> list[tuple[str, Any]]:
        """The pairs of a list of a request's `key` and `value`, one switched off left out."""
        return [(name, self.fill(p.get("value")) or None) for p in map(_map, _list(pairs))
                if not p.get("disabled") and (name := self.fill(p.get("key")))]

    def place(self, url: Any) -> tuple[str, str, list[tuple[str, Any]]]:
        """(the server, the path, the query) of a request's `url`, text or in parts. A variable the collection does not
        define names no server where it opens the URL."""
        parts = _map(url)
        if "host" in parts or "path" in parts:
            host, path = (sep.join(_said(x.get("value") if isinstance(x, dict) else x) for x in given)
                          if isinstance(given, list) else _said(given or "")
                          for given, sep in ((parts.get("host"), "."), (parts.get("path"), "/")))
            scheme, port = _said(parts.get("protocol")), _said(parts.get("port"))
            if host and scheme and "://" not in host and not host.startswith("{{"):
                host = f"{scheme}://{host}"
            text = host + (f":{port}" if port else "") + "/" + path.lstrip("/")
            query = self.listed(parts.get("query"))
        else:
            text, _, asked = _said(parts.get("raw") if parts else url).partition("#")[0].partition("?")
            query = list(_pairs(self.fill(asked)))
        if (opens := _OPENS.match(text)) is not None and opens[1].strip() not in self.variables:
            text = text[opens.end():]
        text = self.fill(text)
        if text and "://" not in text and not text.startswith("/"):
            text = f"//{text}"                      # a host with no scheme
        path = _AUTHORITY.sub("", text)
        return ("" if path == text else text), path, query


def _like(given: Any) -> Any:
    """The neutral value of the type `given` has."""
    kind = {bool: "boolean", int: "integer", float: "number", list: "array", dict: "object"}.get(type(given), "string")
    return _neutral(kind)
