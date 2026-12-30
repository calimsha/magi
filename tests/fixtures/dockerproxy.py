"""The allowlists of the Docker socket proxies as decision functions. They are read from the haproxy configuration
that compose.yaml mounts into each proxy and evaluated as haproxy does, with no proxy running. Only the forms of a
rule these files use are understood, and any other fails an assertion or a lookup."""
import re
import shlex
from collections.abc import Callable, Iterable
from urllib.parse import quote, unquote

from fixtures.engyaml import load_yaml
from fixtures.frozen import REPO

from magi.config.containers import RUNNER_CONTAINER
from magi.pods.hostsafe import container_refused

Condition = Callable[[str, str], bool]
_METHODS = {"METH_GET": {"GET", "HEAD"}, "METH_POST": {"POST"}, "METH_PUT": {"PUT"}}
_SECTIONS = ("global", "defaults", "frontend", "backend", "listen")


def compose() -> dict:
    return load_yaml(REPO / "compose.yaml")


def _fetch(words: list[str]) -> Condition:
    assert words[0] == "path,url_dec" and words[1] == "-m", words
    if words[2] == "reg":
        rx = re.compile(words[-1], re.IGNORECASE if "-i" in words else 0)
        return lambda m, p: bool(rx.search(p))
    assert words[2] == "end"
    return lambda m, p: p.endswith(words[3])


def _condition(words: list[str], acls: dict[str, Condition]) -> Condition:
    """The terms of an `if`, each of which must hold: an anonymous acl `{ … }`, a method acl, a named acl or its
    negation."""
    terms: list[Condition] = []
    while words:
        t = words.pop(0)
        if t == "{":
            inner = words[:words.index("}")]
            words = words[words.index("}") + 1:]
            terms.append(_fetch(inner))
        elif t in _METHODS:
            terms.append(lambda m, p, ok=_METHODS[t]: m in ok)
        else:
            a = acls[t.lstrip("!")]
            terms.append((lambda m, p, a=a: not a(m, p)) if t.startswith("!") else a)
    return lambda m, p: all(t(m, p) for t in terms)


def _config(service: str, cfg: str) -> list[list[str]]:
    """The sections of the haproxy configuration compose.yaml mounts into `service` as `cfg`, each its lines without
    the comments, its header first."""
    doc = compose()["services"][service]
    src, dst = next(v.split(":")[:2] for v in doc["volumes"] if v.split(":")[0].endswith(f"/{cfg}"))
    assert doc["command"] == ["haproxy", "-f", dst]
    sections: list[list[str]] = []
    for ln in (ln.strip() for ln in (REPO / src).read_text().splitlines()):
        if ln.split(" ", 1)[0] in _SECTIONS:
            sections.append([ln])
        elif ln and not ln.startswith("#") and sections:
            sections[-1].append(ln)
    return sections


def listeners(service: str, cfg: str) -> list[list[str]]:
    """Every `bind` and `stats socket` line of the configuration `cfg` of `service`, in any section, split into
    words."""
    lines = [ln.split() for s in _config(service, cfg) for ln in s]
    return [w for w in lines if w[0] == "bind" or w[:2] == ["stats", "socket"]]


def rules(service: str, cfg: str) -> list[tuple[str, Condition | None]]:
    """The `http-request` rules of `service`, in the file's order: (`allow` or `deny`, its condition, None for a rule
    without one). The patterns are plain EREs, which Python's re reads the same way."""
    sections = _config(service, cfg)
    entries = [s for s in sections if s[0].split(" ", 1)[0] in ("frontend", "listen")]
    assert [s[0] for s in entries] == ["frontend dockerfrontend"], cfg
    assert not [ln for s in sections if s is not entries[0] for ln in s if ln.startswith(("http-request", "tcp-request"))]
    acls: dict[str, Condition] = {}
    out: list[tuple[str, Condition | None]] = []
    for ln in entries[0][1:]:
        w = shlex.split(ln, posix=False)
        if w[0] == "acl":
            assert w[1] not in acls, w[1]                   # a repeated acl name would OR its patterns
            acls[w[1]] = _fetch(w[2:])
        elif w[0] in ("http-request", "tcp-request"):
            assert w[0] == "http-request" and w[1] in ("allow", "deny") and (len(w) == 2 or w[2] == "if"), ln
            out.append((w[1], _condition(w[3:], acls) if len(w) > 2 else None))
    return out


def proxy(service: str, cfg: str) -> Callable[[str, str], bool]:
    """`rules` as a function (method, path) -> allowed. The first rule whose condition holds decides, and a request no
    rule decides goes on to the Docker socket."""
    decide = rules(service, cfg)

    def allowed(method: str, path: str) -> bool:
        p = unquote(path.split("?", 1)[0])
        return next((action == "allow" for action, cond in decide if cond is None or cond(method, p)), True)
    return allowed


def core_proxy():
    return proxy("docker-proxy", "core.cfg")


def web_proxy():
    return proxy("docker-proxy-web", "web.cfg")


FULL_ID = "0123456789abcdef" * 4
# every container endpoint web.cfg allows on some container, as (method, path end)
CONTAINER_OPS = (("GET", "json"), ("POST", "exec"), ("GET", "top"), ("PUT", "archive"), ("POST", "start"),
                 ("POST", "stop"), ("POST", "restart"))
# the path ends of every endpoint of the Docker API on a container its path names, but the container's delete
CONTAINER_ENDPOINTS = ("json", "top", "logs", "changes", "export", "stats", "resize", "start", "stop", "restart",
                       "kill", "update", "rename", "pause", "unpause", "attach", "attach/ws", "wait", "archive", "exec")
METHODS = ("GET", "HEAD", "POST", "PUT", "DELETE")
# container names: pods', runners', magi-core, the stack's others, names neither rule takes, ids
SAMPLE_NAMES = ("exegol-box1", "exegol-a.b_c-d", "exegol-0", "magi-runner-pi", "magi-runner-lab_x.y", "magi-core",
                "magi-web", "magi-docker-proxy", "magi-docker-proxy-web", "magi-gw-x", "kali-lab", "postgres", "box1", "exegol-",
                "exegol-.x", "exegol-_x", "exegol--x", "exegol-Box", "EXEGOL-box1", "magi-runner-", "magi-runner-.x",
                "magi-runner-_x", "Magi-Runner-pi", "MAGI-CORE", "magi-core-x", "exegol-a/b", "..", FULL_ID, "abc123",
                "0123456789ab")


def _kinds(name: str) -> set[str]:
    """What `name` is by the code's own rules: a pod's container, a runner's or magi-core."""
    return {k for k, ok in (("pod", container_refused(name) is None), ("core", name == "magi-core"),
                            ("runner", re.fullmatch(RUNNER_CONTAINER, name) is not None)) if ok}


def misjudged(allowed: Callable[[str, str], bool], granted: dict[str, tuple[set[str], set[str]]],
              names: Iterable[str] = SAMPLE_NAMES) -> list[tuple[str, str, str]]:
    """(method, name, endpoint) of every request the proxy judges otherwise than `granted`: endpoint -> (the methods
    it is allowed with, the kinds of container it is allowed on, as `_kinds` names them). Nothing else is allowed."""
    out = []
    for name in names:
        kinds = _kinds(name)
        for op in CONTAINER_ENDPOINTS:
            methods, on = granted.get(op, (set(), set()))
            for method in METHODS:
                want = method in methods and bool(kinds & on)
                if any(allowed(method, f"{v}/containers/{quote(name, safe='')}/{op}") != want for v in ("", "/v1.47")):
                    out.append((method, name, op))
    return out
