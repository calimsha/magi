"""Requests a scout gives as data and the harness sends (`mcp/tools_requests.py`).

- **The text read is the text sent.** `read` makes of what the scout gave the request as its bytes stand
  (`Request.text`). curl is given each line and adds none, so the operator at a gate reads what the target does.
- **What goes.** `Request.asks` says whether the operator is asked first, `refusal` what is never sent: by the program
  that reads the scans' templates (`exec/programs/sends_login.py`), a header that holds a key, and the common attack
  forms (`FORMS`). A recorded credential and the scope are the tool's to ask.
- **The job.** `command` sends a list in order, with no redirect, no proxy and no configuration file of curl's. It keeps
  each answer under `evidence/requests/` below its request, with the address that answered and the certificate it
  showed, unless the pod's gateway minted that. It prints the start of each answer, a proof as any job's output is."""
from __future__ import annotations

import hashlib
import json
import re
import secrets
import shlex
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from typing import Any, NamedTuple
from urllib.parse import unquote as decoded

from pydantic import BaseModel, ConfigDict, Field

from magi.addresses import address_key, host_of
from magi.clock import utc_compact
from magi.engagement.models import GATEWAY_CA
from magi.redaction import issued_key, secret_place

from .programs.sends_login import Check, Unjudged

KEPT, TABLE = "evidence/requests", "evidence/requests.tsv"      # under the workspace: a directory a call, a line a request
LIST_CHARS = 40_000          # the characters of the requests of one call
BODY_CHARS = 4000            # and of one body, which the operator reads whole
SHOWN_BYTES = 4000           # the bytes of an answer's body the job prints
_ADDRESS = re.compile(r"(https?)://([A-Za-z0-9_][A-Za-z0-9._-]*|\[[0-9A-Fa-f:.]+\])(?::([0-9]{1,5}))?((?:[/?][!\x22$-~]*)?)", re.IGNORECASE)
_NAME = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+")
_EMPTY = re.compile(r"\s*\{\s*\}\s*")
# the headers that say how the request is carried, which the harness writes, and those that hold what signs a request in
CARRIES = re.compile(r"host|content-length|transfer-encoding|connection|expect|te|trailer|upgrade|proxy-.*", re.IGNORECASE)
_KEY = re.compile(r"auth|token|cookie|key|secret|passw|session", re.IGNORECASE)


class Asked(BaseModel):
    """One request."""
    model_config = ConfigDict(extra="forbid")
    method: str = Field(description="GET, HEAD, OPTIONS or POST")
    address: str = Field(max_length=2000, description="the whole address, `https://host[:port]/path?query`, percent-encoded")
    headers: dict[str, str] = Field(default_factory=dict, description="beside `Host`, the browser's name, `Accept`, the "
                                    "length, the headers of `roe.scan.headers` and, where none is given, a body's "
                                    "`Content-Type`, which the harness writes")
    body: str = Field("", max_length=BODY_CHARS, description="sent as given, in UTF-8")
    at: str = Field("", description="the IP address to connect to in place of the one the name resolves to")
    made_up: bool = Field(False, description="this address cannot exist: its answer is shown beside the others of its host")


class RequestError(ValueError):
    """A request that is not sent: the reason, as a scout reads it."""


class Form(NamedTuple):
    """A common attack form. `spelled` is searched in the decoded path (`/…`) and in each parameter (`?name=value`);
    `refused` and `allowed` end an address it refuses and a near one that is an ordinary read."""
    says: str
    spelled: re.Pattern[str]
    refused: str
    allowed: str


_AFTER = r"(?:(?:or|and|union)\b|;|--|\#|/\*)"           # what SQL goes on with once a quote has ended its string
# A string that stands whole between its quotes: an OData literal (its own quote doubled), a JSON or GraphQL string
_STRING = rf"""(?:(?<![^\s+=:,(\[{{/?&])|\b(?:datetime(?:offset)?|guid))(?P<q>['"])
    (?:(?<=\w)(?P=q){{2}}(?=\w)|(?!(?P=q)|['"][\s+)]*{_AFTER}).)*(?P=q)(?=[\s+:,)}}\]&#/]|;\$|\Z)"""
_GAP = r"(?>[\s+(]|/\*[^*]*\*/)++"
_OWN = r"(?<![\w.-])(?:127\.0\.0\.1|localhost|169\.254\.169\.254)(?![\w-]|\.\w)"

FORMS = tuple(Form(says, re.compile(spelled, re.VERBOSE | re.IGNORECASE | re.DOTALL), refused, allowed)
              for says, spelled, refused, allowed in (
    ("a quote that SQL follows", rf"\A(?>{_STRING}|[^'\"]|['\"](?![\s+)]*{_AFTER}))*+['\"]",
     "/a?id=1' or '1'='1", "/a?$filter=name eq 'x' and state eq 'OR'"),
    ("a value that ends in a lone quote", r"""\A(?:[^']*(?:'[^']*'[^']*)*'|[^"]*(?:"[^"]*"[^"]*)*")\Z""",
     "/a?id=1'", "/Products('A1')?name=O'Brien&q=\"x\""),
    ("a UNION SELECT", rf"\bunion{_GAP}(?:(?:all|distinct)\b{_GAP})?select\b",
     "/a?id=1 union all select 1", "/a?q=union+members"),
    ("an SQL call that waits", rf"(?<![a-z])sleep\s*\(|\bbenchmark\s*\(|\bwaitfor{_GAP}delay\b",
     "/a?id=sleep(5)", "/a?q=sleep+benchmark"),
    ("a script or an image tag", r"<\s*(?:script|img|svg)\b", "/a?q=<script>alert(1)</script>", "/a?q=a<b"),
    ("an event handler in a tag", r"<[a-z][^<>]*[\s/+\"']on[a-z]+\s*=", "/a?q=<body onload=x>", "/a?q=<b>&online=1"),
    ("a javascript: address", r"\bjavascript:", "/a?next=javascript:alert(1)", "/a?type=javascript"),
    ("a climb out of a folder", r"\.\.[/\\]", "/a/../../etc/passwd", "/compare/v1.0...v2.0?range=1..5"),
    ("a template's expression", r"\{\{|\$\{|\#\{|<%", "/a?q={{7*7}}", "/a?query={user{name}}&$top=5"),
    ("a shell's substitution", r"\$\(|`", "/a?h=$(id)", "/Products('A1')/$count?f=(a)"),
    ("a shell's next command", r"""[;|][\s+]*+(?:/(?:usr/)?s?bin/\w|(?:id|whoami|uname|ls|ifconfig|ipconfig)(?=[\s+;|&<>\#"')]|\Z)
        |(?:cat|ping|sleep|curl|wget|nslookup|dig|nc|echo|bash|sh|cmd|powershell|python3?|perl|php)(?=[\s+<$]))""",
     "/a?h=x;id", "/a;v=1F;id=5?sort=name|type"),
    ("a null byte", r"\0", "/a?f=x%00", "/a?q=100%25"),
    ("a line break", r"[\r\n]", "/a?q=x%0d%0aSet-Cookie:a", "/a?q=x%20y%09z"),
    ("an address of the server's own files or services", r"\bfile:[/\\]|\bgopher:", "/a?u=file:///etc/passwd", "/a?q=profile:x"),
    ("the server's own address", rf"(?:\A\?.*?|://){_OWN}", "/a?u=http://169.254.169.254/latest", "/docs/localhost?v=1.127.0.0.1"),
))


def form_in(target: str) -> str:
    """The attack form `target`, an address past its host, carries plain or percent-encoded once or twice, or ""."""
    path, _, query = target.partition("?")
    return _form(path, *(f"?{p}" for p in query.split("&")))


def _form(*parts: str) -> str:
    once = [*map(decoded, parts)]
    texts = dict.fromkeys((*once, *map(decoded, once)))
    return next((f.says for f in FORMS if any(map(f.spelled.search, texts))), "")


@dataclass(frozen=True)
class Request:
    """A request as it goes out. `port` "" is the scheme's own, `at` "" the address the name resolves to; `head` holds
    the lines after the first, and `given` those of them that are the scout's own."""
    method: str
    scheme: str
    host: str
    port: str
    target: str
    at: str
    head: tuple[tuple[str, str], ...]
    given: tuple[tuple[str, str], ...]
    body: str
    made_up: bool

    @property
    def origin(self) -> str:
        return f"{self.scheme}://{_place(self.host, self.port)}"

    @property
    def address(self) -> str:
        return self.origin + self.target

    @property
    def text(self) -> str:
        """The request as its bytes stand, each line of its head ended by CR LF there."""
        return "\n".join((f"{self.method} {self.target} HTTP/1.1", *(f"{k}: {v}" for k, v in self.head), "", self.body))

    @property
    def goes_to(self) -> str:
        return self.address + (f" at {self.at}" if self.at else "")

    @property
    def asks(self) -> bool:
        """Whether the operator is asked first: it holds a body, but a POST's empty object."""
        return bool(self.body) and not (self.method == "POST" and _EMPTY.fullmatch(self.body))


def read(asked: Asked, agent: str, headers: Sequence[str] = ()) -> Request:
    """`asked` as it goes out under the browser's name `agent`, with the `headers` that identify the tester. RequestError for
    an address, a header or a body that would not go out as it reads."""
    if not _NAME.fullmatch(asked.method):
        raise RequestError("its method is one word")
    m, host = _ADDRESS.fullmatch(asked.address), host_of(asked.address)
    if m is None or host is None or int(m[3] or 1) not in range(1, 65536):
        raise RequestError("its address is none: give it whole, `https://host[:port]/path?query`, with no account and no part "
                           "after `#`, and percent-encode a blank and what is not ASCII")
    if asked.at and (address_key(asked.at) is None or address_key(host) is not None):
        raise RequestError("`at` is one IP address, for a request whose address holds a name")
    given = tuple((k.strip(), v.strip()) for k, v in asked.headers.items())
    for name, value in given:
        if not _NAME.fullmatch(name) or not value or not value.isascii() or not value.isprintable():
            raise RequestError(f"its header {name[:60]!r} is a name and a value of printable ASCII on one line")
        if CARRIES.fullmatch(name):
            raise RequestError(f"the harness writes its header {name}: name the host in `address` and where to connect in `at`")
    names = [name.lower() for name, _ in given]
    if len({*names}) < len(names):
        raise RequestError("it gives a header twice")
    if asked.body and (asked.method == "HEAD" or not asked.body.replace("\n", "").replace("\t", "").isprintable()):
        raise RequestError("its body is text the operator can read as it goes out, and none of a HEAD")
    port, target = str(int(m[3])) if m[3] else "", m[4] if m[4].startswith("/") else f"/{m[4]}"
    kind = [("Content-Type", "application/x-www-form-urlencoded" if _json(asked.body) is None else "application/json")]
    length = [("Content-Length", str(len(asked.body.encode())))]
    head = (("Host", _place(host, port)),
            *((k, v) for k, v in (("User-Agent", agent), ("Accept", "*/*"), *((k, v) for k, _, v in (h.partition(": ") for h in headers)))
              if v and k.lower() not in names), *given,
            *(kind if asked.body and "content-type" not in names else ()), *(length if asked.body or asked.method == "POST" else ()))
    return Request(asked.method, m[1].lower(), host, port, target, address_key(asked.at) or "", head, given, asked.body, asked.made_up)


def _place(host: str, port: str) -> str:
    return (f"[{host}]" if ":" in host else host) + (f":{port}" if port else "")


def _json(text: str) -> dict | list | None:
    try:
        held = json.loads(text)
    except ValueError:
        return None
    return held if isinstance(held, dict | list) else None


def _values(held: Any, name: str = "") -> Iterator[str]:
    """Each value of a JSON body as a parameter (`?name=value`), and each name; a line's end in one is a blank."""
    if isinstance(held, dict):
        for key, value in held.items():
            yield f"?{key}"
            yield from _values(value, key)
    elif isinstance(held, list):
        for value in held:
            yield from _values(value, name)
    elif isinstance(held, str):
        yield f"?{name}={' '.join(held.splitlines())}"


def refusal(r: Request, asks: bool) -> str | None:
    """Why `r` is never sent, whoever would allow it; None when it may be. `asks`: the operator reads the call's
    requests, so none may hold what so much as reads as a secret."""
    if name := next((k for k, _ in r.given if _KEY.search(k)), None):
        return f"its header {name} holds what signs a request in: a cookie, a token or a key"
    check = Check({"http": [{"raw": [r.text]}]})
    signs = [("it sends ", str(s)) for s in check.signs() if not isinstance(s, Unjudged)] or [
        ("whether it signs in cannot be told: ", str(s)) for s in check.signs() if r.body]
    if said := [*map("".join, signs), *check.requests(check.blocks[0][1])]:
        return "; ".join(dict.fromkeys(said))
    held = _json(r.body)
    parts = _values(held) if held is not None else (f"?{p}" for p in " ".join(r.body.splitlines()).split("&"))
    for place, form in (("address", form_in(r.target)), ("headers", _form(*(f"?{k}={v}" for k, v in r.given))),
                        ("body", _form(*parts))):
        if form:
            return f"its {place} carries {form}, which tests what it is sent to"
    if (asks or issued_key(r.text)) and (place := secret_place(r.text)) is not None:
        return f"it holds what reads as a secret ({place})"
    return None


def digest(rs: Sequence[Request]) -> str:
    """What the operator's answer to `rs` stands on: each request whole, where it goes, in their order."""
    return hashlib.sha256(json.dumps([[r.scheme, r.at, r.text] for r in rs]).encode()).hexdigest()


def _beside(rs: Sequence[Request], k: int) -> int:
    """The place, from 1, of the made-up request of `rs` shown beside request `k`: one to its origin, by its method and
    `at` where there is one; 0 for none."""
    same = [n for n, r in enumerate(rs, 1) if r.made_up and r.origin == rs[k].origin]
    return 0 if rs[k].made_up else next((n for n in same if (rs[n - 1].method, rs[n - 1].at) == (rs[k].method, rs[k].at)),
                                       next(iter(same), 0))


# The job: `ask <n> <address> <body> <curl's arguments>` sends one request and keeps its answer, `tell <n> <made-up n>` prints
# its line and `show <n>` its answer. What curl's version does not know of a certificate (`%{certs}`) stays out of the file.
_JOB = r"""
mkdir -p "$kept" || exit 1
answered=1
ask() {
  local n=$1 address=$2 body=$3 f="$kept/$1" got meta failed ip minted; shift 3
  if [ -n "$body" ]; then set -- "$@" --data-raw "$body"; fi
  : > "$f.head"; : > "$f.body"
  got=$(curl -q -sS -v -A '' --http1.1 --globoff --path-as-is --insecure --noproxy '*' --proto '=http,https' --max-time 30 \
    --max-filesize 20000000 -D "$f.head" -o "$f.body" -w '%{http_code}\t%{size_download}\t%{remote_ip}\n%{certs}' \
    "$@" 2> "$f.log" < /dev/null); failed=$?
  if [ "$1" = -I ]; then : > "$f.body"; fi
  meta=${got%%$'\n'*}; IFS=$'\t' read -r status[n] size[n] ip <<< "$meta"
  said[n]="$address"
  if [ "${status[n]}" = 000 ]; then
    end[n]="no answer: $(grep '^curl: ' "$f.log" | tail -n 1)"
  else
    answered=0 end[n]="${status[n]}, ${size[n]} bytes, from $ip"
    if [ $failed != 0 ]; then end[n]="${end[n]}, cut short: $(grep '^curl: ' "$f.log" | tail -n 1)"; fi
  fi
  minted=$(grep -cE '^\* *issuer:.*CN ?= ?GATEWAY_CA *([;,]|$)' "$f.log")
  { printf '# anonymous: %s\n' "$address"; sed -n 's/^> //p' "$f.log" | tr -d '\r'
    if [ -n "$body" ]; then printf '%s\n\n' "$body"; fi
    printf '# %s\n' "${end[n]}"
    if [ "$minted" = 0 ]; then
      sed -n '/^\* *Server certificate:/,/^\* *issuer:/s/^\* */# /p' "$f.log"
      printf '%s\n' "$got" | sed -n 's/^X509v3 Subject Alternative Name:/# names: /p' | head -n 1
    else
      echo '# certificate: not read, the gateway shows its own there'
    fi
    tr -d '\r' < "$f.head"; } > "$f.http"
  shown[n]=$(cat "$f.http"); cat "$f.body" >> "$f.http"
  printf '%s\n' "$got" | sed -n '/^-----BEGIN CERTIFICATE-----/,/^-----END CERTIFICATE-----/p' > "$f.pem"
  if [ "$minted" != 0 ] || [ ! -s "$f.pem" ]; then rm -f "$f.pem"; fi
  rm -f "$f.head" "$f.log"
  printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$(date -u +%FT%TZ)" "$session" "${address/ /$'\t'}" "${status[n]}" "${size[n]}" "$f.http" >> "$table"
}
tell() {
  printf '%s. %s: %s\n' "$1" "${said[$1]}" "${end[$1]}"
  [ "$2" = 0 ] || printf '   beside the made-up %s: %s%s\n' "${said[$2]}" "${end[$2]}" \
    "$([ "${status[$1]}" = "${status[$2]}" ] && cmp -s "$kept/$1.body" "$kept/$2.body" && echo ' (the same answer)')"
}
show() {
  printf '\n--- %s: %s\n%s\n\n' "$1" "$kept/$1.http" "${shown[$1]}"
  if LC_ALL=C grep -q -a -P '\x00' "$kept/$1.body"; then echo '(no text)'; else head -c SHOWN "$kept/$1.body"; fi
}
""".replace("SHOWN", str(SHOWN_BYTES)).replace("GATEWAY_CA", GATEWAY_CA)


def command(rs: Sequence[Request], *, workspace: str, session: str, rate: float) -> str:
    """The job that sends `rs` for `session`, one after another at `rate` a second."""
    kept = f"{workspace}/{KEPT}/{utc_compact()}-{secrets.randbelow(10**8):08d}"
    lines = [f"kept={shlex.quote(kept)} table={shlex.quote(f'{workspace}/{TABLE}')} session={shlex.quote(session)}", _JOB]
    for n, r in enumerate(rs, 1):
        words = [*(("-I",) if r.method == "HEAD" else ("-X", r.method)), *(w for k, v in r.head for w in ("-H", f"{k}: {v}")),
                 *(("--resolve", f"{r.host}:{r.port or {'http': 80, 'https': 443}[r.scheme]}:{_place(r.at, '')}") if r.at else ()),
                 "--request-target", r.target, f"{r.origin}/"]             # as given: curl rewrites the path of an address
        lines += [f"sleep {1 / rate:.3f}"] * (n > 1)
        lines.append(f"ask {n} {shlex.quote(f'{r.method} {r.address}')} {shlex.quote(r.body)} {shlex.join(words)}")
    lines += [f"tell {n} {_beside(rs, n - 1)}" for n in range(1, len(rs) + 1)]
    return "\n".join([*lines, *(f"show {n}" for n in range(1, len(rs) + 1)), "exit $answered"])
