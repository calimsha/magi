"""A check by template the harness runs for a scout (`mcp/tools_checks.py`): one of nuclei's own templates, by its id.

- **Read whole before anything is sent**, in the pod, by the program that reads the scans' templates
  (`exec/programs/sends_login.py`). `refusal` adds what the engagement bars. One that sends a `body` waits for the
  operator, who is shown `facts`.
- **The text read is the text run.** The harness writes the text that was judged beside the run's answers. The job
  compares its digest, the one the operator's decision names, before nuclei starts, and nuclei runs that file alone,
  only while its maker's signature holds (`-dut`).
- **The job** asks the origins it is given and no other: no redirect followed, no retry, no out-of-band address. It
  prints each address that gave no answer and fails when none gave one, since nuclei ends alike on a silent host and a
  clean one."""
from __future__ import annotations

import hashlib
import json
import re
import secrets
import shlex
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from magi.addresses import host_of, network
from magi.clock import utc_compact
from magi.redaction import redact_secret_text, secret_place
from magi.state.rank import refusing

from .pipelines import Policy
from .programs import PROGRAMS

KEPT = "evidence/checks"             # under the workspace: a directory a run, the template and its answers in it
# the reader (`$1`) asked for the template of id `$2`, under the directory the pod's nuclei says its templates are in
_READ = """from=$(nuclei -tl -tags none -duc -silent < /dev/null | sed -n 's/^Listing available .*nuclei templates for //p')
exec python3 -I -c "$1" check "$from" "$2"
"""
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")
_VALUE = re.compile(r"\w[\w-]{0,63}(?:\.\d+)*", re.ASCII)       # one word or number, a version among them
_EXPRESSION = re.compile(r"\{\{[^{}\n\]]*\}\}")
# of the answers nuclei keeps, a file a host and template, those that refuse an address of the origin the first request of the
# file went to, each as httpx writes a reply: what a body says of another host is nothing
_REFUSED = r"""FNR == 1 { url = ""; own = match($NF, /^https?:\/\/[^\/]+/) ? substr($NF, 1, RLENGTH) : "" }
/ Dumped HTTP response http/ { url = $NF; next }
/^HTTP\// && url != "" { sub(/\r$/, "")
  if (index(" " origins " ", " " own " ") && index(url, own "/") == 1 && index(codes, "," $2 ",") && url !~ /["\\]/)
    printf "{\"url\":\"%s\",\"input\":\"%s\",\"status_code\":%d,\"failed\":false}\n", url, url, $2
  url = "" }"""
SHOWN_MAX, SHOWN_CHARS = 20, 4000    # the requests, or the lines of the rule, a gate shows, and the characters of each
# what a scout does with a claim no look it may take settles: that of its picked host it ends itself, any other it hands on
LEFT = ("What needs more is, on the host the operator picked for you, a dead end that awaits a `judgement` `of: depth` "
        "(record_deadend), and on any other a lead (record_lead)")
_LIST = "`grep -rl 'tags:.*<product>' {}/http` lists the files of a product's, each named for its id"


class CheckError(ValueError):
    """A check that is not run: the reason, as a scout reads it."""


@dataclass(frozen=True)
class Reading:
    """What the reader says of a template (`sends_login.py::checked`)."""
    id: str
    file: str
    text: str | None
    tags: Sequence[str]
    asks: Sequence[str]
    sends: Sequence[str]
    rule: Sequence[str]
    given: Mapping[str, Sequence[str]]
    needs: Sequence[str]
    agent: bool
    body: bool
    never: Sequence[str]

    @property
    def digest(self) -> str:
        return hashlib.sha256((self.text or "").encode()).hexdigest()

    def asks_for(self, page: str) -> bool:
        """Whether one of its requests is for `page` at the root of a host, the values it gives by itself put in."""
        def meant(address: str) -> str:
            pieces = _EXPRESSION.split(address), [e.strip("{} ") for e in _EXPRESSION.findall(address)]
            values = ["" if e in ("BaseURL", "RootURL") else f"(?:{'|'.join(map(re.escape, self.given.get(e) or ['\0']))})" for e in pieces[1]]
            return "".join(re.escape(text) + value for text, value in zip(pieces[0], [*values, ""], strict=True))
        return any(re.fullmatch(meant(re.split("[?#]", ask.partition(" ")[2])[0]), page) for ask in self.asks)

    @property
    def kept(self) -> str:
        """The file the operator reads this very text in."""
        return f"{KEPT}/{self.id}-{self.digest[:12]}.yaml"

    @property
    def said(self) -> str:
        """All its requests hold, with the values it gives them, as one text."""
        return "\n".join([*self.sends, *(v for values in self.given.values() for v in values)])


@dataclass(frozen=True)
class Planned:
    """A check as it is run: the pod directory it is `kept` in, the `files` written first, the job's `command` and its
    `rate`, requests a second."""
    kept: str
    files: Mapping[str, str]
    command: str
    rate: int


def origin(raw: str) -> tuple[str, str]:
    """(the whole address `raw` names, its host). CheckError for anything but `http(s)://host[:port]`."""
    try:
        u = urlsplit(raw.strip())
        host, port = host_of(u.netloc), u.port
    except ValueError:
        u, host, port = urlsplit(""), None, None
    if host is None or u.scheme not in ("http", "https") or u.path not in ("", "/") or u.query or u.fragment or "@" in u.netloc:
        raise CheckError(f"{raw[:120]!r} is no host of a check: give each by its whole address, https://host[:port], with no "
                         "path, query or account")
    return f"{u.scheme}://{f'[{host}]' if ':' in host else host}{f':{port}' if port else ''}", host


def read(ex: Any, template: str) -> Reading:
    """The template of id `template` among the pod's own of nuclei. CheckError for a name that is no id, an id none has
    and templates that cannot be read."""
    if not _ID.fullmatch(template):
        raise CheckError(f"{template[:120]!r} is no id of a template nuclei ships ({_LIST.format('~/nuclei-templates')})")
    code, out, err = ex.sh(ex.shell_env_prelude() + _READ, args=[PROGRAMS["sends_login"].read_text(), template])
    if code != 0:
        raise CheckError(f"nuclei's templates could not be read in the pod, so nothing was sent: {err.strip()[-200:] or f'exit {code}'}")
    got = Reading(**json.loads(out))
    if got.text is None:
        raise CheckError(f"no template nuclei ships has the id {template}: {_LIST.format(got.file)}")
    return got


def refusal(template: str, got: Reading, values: Mapping[str, str], policy: Policy) -> str | None:
    """Why the check by `template`, read as `got`, is not run with the variables `values`; None when it may be."""
    if got.never:
        return (f"no check runs the template {template}: {'; '.join(got.never[:3])}. Nobody is asked for it. {LEFT}")
    if barred := [t for t in policy.never if t in got.tags]:
        return f"no check runs the template {template}: it is tagged {', '.join(barred)}, which no scan runs. Nobody is asked for it. {LEFT}"
    if (held := secret_place(_EXPRESSION.sub("", got.said))) is not None:
        return (f"no check runs the template {template}: what it sends and gives, its expressions left out, holds what reads "
                f"as a secret ({held}), and a check holds no credential. Nobody is asked for it. {LEFT}")
    if values.keys() != set(got.needs):
        return (f"the template {template} takes {f'a value for {', '.join(got.needs)}' if got.needs else 'no variable'}, and the "
                f"call gives {', '.join(values) or 'none'}")
    for name, value in values.items():
        if not _VALUE.fullmatch(value) or network(value) is not None:
            return f"the value of `{name}` is one word or one number: no address, no query and no operation's name"
        if (held := secret_place(f"{name}={value}")) is not None:
            return f"`{name}=` with its value reads as a secret ({held}), and a check holds no credential"
    return None


def _shown(text: str) -> str:
    """`text` of a template as the gate shows it: secrets masked, expressions as written, cut at SHOWN_CHARS."""
    text = redact_secret_text(_EXPRESSION.sub(lambda m: f"[secret: {m[0]}]", text))
    text = re.sub(r"\[secret: (\{\{.*?\}\})\]", r"\1", text)
    return text if len(text) <= SHOWN_CHARS else f"{text[:SHOWN_CHARS]}… (cut: {SHOWN_CHARS} of its {len(text)} characters)"


def _listed(texts: Sequence[str]) -> list[str]:
    more = len(texts) - SHOWN_MAX
    return [_shown(t) for t in texts[:SHOWN_MAX]] + ([f"… and {more} more"] if more > 0 else [])


def facts(got: Reading, values: Mapping[str, str]) -> dict[str, str | list[str]]:
    """What the operator is shown of the check by `got` with the variables `values`."""
    return {"template": got.id, "requests": _listed(got.sends), "rule": _listed(got.rule) or ["none: it judges nothing"],
            **({"given": _listed([f"{k} ({len(v)}): {', '.join(v)}" for k, v in got.given.items()])} if got.given else {}),
            "variables": [f"{k}={v}" for k, v in values.items()] or ["none"]}


def planned(got: Reading, origins: Sequence[str], values: Mapping[str, str], policy: Policy,
            workspace: str) -> Planned:
    """The run of the check by `got` on `origins`; `refusal` has passed it, and the operator one that sends a `body`."""
    run = f"{got.id}-{utc_compact()}-{secrets.randbelow(10**8):08d}"
    kept, out, text = f"{workspace}/{KEPT}/{run}", f"{workspace}/recon/check-{run}", got.text or ""
    file, answers, silent = f"{kept}/{got.file}", f"{kept}/answers", f"{kept}/unanswered.jsonl"
    rate = policy.rate("http_rps")
    words = ["nuclei", *(w for o in origins for w in ("-u", o)), "-t", file, "-dut", "-type", "http",
             "-etags", ",".join(policy.never), "-rl", str(rate), "-retries", "0", "-ni", "-duc", "-dr",
             # an `-H` stands in the place of the file's whole list: the browser's name goes, the headers stay
             *(w for h in ("Accept-Language:en", *policy.scan.headers) for w in ("-H", h) if got.agent),
             *(w for k, v in values.items() for w in ("-V", f"{k}={v}")),
             "-jsonl", "-silent", "-sresp", "-srd", answers, "-elog", silent, "-o", f"{out}/nuclei.jsonl"]
    command = (f"printf '%s  %s\\n' {got.digest} {shlex.quote(file)} | sha256sum -c --status || "
               "{ echo 'the template is not the text that was read: nothing was sent' >&2; exit 1; }\n"
               f"mkdir -p {shlex.quote(out)} && NUCLEI_TEMPLATES_DIR={shlex.quote(kept)} {shlex.join(words)} < /dev/null || exit 1\n"
               f"test ! -s {shlex.quote(silent)} || jq -r '\"no answer: \\(.input): \\(.error)\"' {shlex.quote(silent)} | sort -u\n"
               f"find {shlex.quote(answers)} -type f -exec awk -v codes=,{','.join(map(str, refusing()))}, "
               f"-v origins={shlex.quote(' '.join(origins))} {shlex.quote(_REFUSED)} {{}} + 2> /dev/null "
               f"| sort -u > {shlex.quote(f'{out}/refused.json')}\n"
               f"grep -rqs 'Dumped HTTP response' {shlex.quote(answers)} || "
               "{ echo 'no host gave an answer: the check says nothing of them' >&2; exit 1; }")
    return Planned(kept, {file: text}, command, rate)
