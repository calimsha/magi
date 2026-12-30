"""The pod-side program of the BloodHound tools: the harness runs this file's text with `python3 -c` in the pod, on a
work directory, a verb and the verb's arguments.

The instance is the pod's own and listens on 127.0.0.1 alone. Its ports are picked free at each start, since two pods
may share the host's network, and its secrets are random, made at the pod's first start. Both stand in the work
directory's `state.json`, mode 0600 in a 0700 directory, which only the pod reads.

- `up`: `start`, detached, unless the API answers or a start runs. `start` first stops what an earlier one left running.
- `ping`: 0 when the API gives any HTTP answer. `status`: its address, its upload jobs, the objects of each kind.
- `load <path>`: uploads a pod file. `query <offset> <limit> <width>`: posts the Cypher on standard input as given,
  prints `rows <total>`, then `limit` lines from `offset`, each cut to `width` characters."""
from __future__ import annotations

import glob
import json
import math
import os
import pwd
import secrets
import signal
import socket
import string
import subprocess
import sys
import time
import urllib.error
import urllib.request
from collections.abc import Callable

ROOT = "/opt/tools/BloodHound-CE"
BINARY = ROOT + "/bloodhound"
PG_DATA = "/var/lib/postgresql/magi-bloodhound"   # the instance's own PostgreSQL cluster, owned by `postgres`
RESULT_MAX = 16 * 1024 * 1024    # the bytes of an answer read at most; one past it is refused undecoded
ERROR_MAX = 64 * 1024            # the bytes of a refusal's body read
PORTS = ("api", "metrics", "postgres", "bolt")
SECRETS = ("admin", "neo4j", "postgres")
# exit statuses: the image lacks BloodHound CE, a refusal (its words on stdout), the admin's login refused, no instance
# answers, an answer past RESULT_MAX, CE's rate limit (the seconds to wait on stdout: this program never waits on it)
NO_INSTANCE, REFUSED, LOGIN, DOWN, TOO_LARGE, BUSY = 3, 4, 5, 6, 7, 8
PING_S, CALL_S, UPLOAD_S = 3, 120, 600      # seconds a request waits for its answer
BOLT_WAIT_S = 180                           # `start`: seconds Neo4j's bolt port has to answer
UPLOADS_SHOWN = 10
UPLOAD_STATUS = {-1: "invalid", 0: "ready", 1: "running", 2: "complete", 3: "canceled", 4: "timed out", 5: "failed",
                 6: "ingesting", 7: "analyzing", 8: "partially complete"}
COUNTS = "MATCH (n) UNWIND labels(n) AS kind RETURN kind + ' ' + toString(count(*)) AS objects"


class Exit(Exception):
    """`status`: that of the HTTP answer the exit comes of, 0 none."""

    def __init__(self, code: int, message: str = "", status: int = 0) -> None:
        super().__init__(message)
        self.code, self.message, self.status = code, message, status


def _path(work: str, name: str) -> str:
    return os.path.join(work, name)


def _write_private(path: str, text: str) -> None:
    """`text` written to `path` through a file made 0600, then renamed over it."""
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def _touch(path: str) -> None:
    with open(path, "w", encoding="utf-8"):
        pass


def read_state(work: str) -> dict | None:
    """The work directory's state, None when it holds none or none that reads."""
    try:
        with open(_path(work, "state.json"), encoding="utf-8") as f:
            state = json.load(f)
        ports, keys = state["ports"], state["secrets"]
        if all(isinstance(ports[p], int) and 0 < ports[p] < 65536 for p in PORTS) and all(
                isinstance(keys[k], str) and keys[k] for k in SECRETS):
            return state
    except (OSError, ValueError, KeyError, TypeError):
        pass
    return None


def free_ports(n: int) -> list[int]:
    """`n` distinct ports of 127.0.0.1 no socket holds, each held until all are picked."""
    held: list[socket.socket] = []
    try:
        for _ in range(n):
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            held.append(s)
            s.bind(("127.0.0.1", 0))
        return [s.getsockname()[1] for s in held]
    finally:
        for s in held:
            s.close()


def _admin_secret() -> str:
    """A random secret CE's password rule takes: twelve characters or more, of four classes."""
    return (secrets.token_urlsafe(24) + secrets.choice(string.ascii_uppercase) + secrets.choice(string.ascii_lowercase)
            + secrets.choice(string.digits) + "!")


def configure(work: str) -> dict:
    """The state of a start, written with CE's and Neo4j's configurations: the secrets the work directory holds (made
    at its first start), ports picked free now."""
    os.makedirs(work, mode=0o700, exist_ok=True)
    os.chmod(work, 0o700)
    old = read_state(work)
    keys = old["secrets"] if old else {"admin": _admin_secret(), "neo4j": secrets.token_urlsafe(24),
                                       "postgres": secrets.token_urlsafe(24)}
    state = {"ports": dict(zip(PORTS, free_ports(len(PORTS)), strict=True)), "secrets": keys}
    _write_private(_path(work, "state.json"), json.dumps(state))
    _write_private(_path(work, "bloodhound.json"), json.dumps(ce_config(work, state), indent=1))
    for d in ("conf", "data", "logs", "run", "import", "plugins"):
        os.makedirs(_path(work, "neo4j/" + d), mode=0o700, exist_ok=True)
    _write_private(_path(work, "neo4j/conf/neo4j.conf"), neo4j_conf(work, state))
    return state


def ce_config(work: str, state: dict) -> dict:
    """CE's configuration: API and metrics on 127.0.0.1, its own databases, the admin's secret, no Cypher update."""
    ports, keys = state["ports"], state["secrets"]
    return {
        "version": 1, "bind_addr": f"127.0.0.1:{ports['api']}", "metrics_port": f"127.0.0.1:{ports['metrics']}",
        "root_url": f"http://127.0.0.1:{ports['api']}/", "work_dir": _path(work, "ce"), "log_level": "INFO",
        "log_path": _path(work, "bloodhound-api.log"), "graph_driver": "neo4j",
        "features": {"enable_auth": True, "enable_cypher_mutations": False},
        "tls": {"cert_file": "", "key_file": ""},
        "database": {"connection": f"user=bloodhound password={keys['postgres']} dbname=bloodhound host=127.0.0.1 "
                                   f"port={ports['postgres']}"},
        "neo4j": {"connection": f"neo4j://neo4j:{keys['neo4j']}@127.0.0.1:{ports['bolt']}/"},
        "collectors_base_path": ROOT + "/collectors",
        "default_admin": {"principal_name": "admin", "password": keys["admin"], "email_address": "admin@localhost",
                          "first_name": "MAGI", "last_name": "Admin", "expire_now": False},
        "recreate_default_admin": True,
    }


_NEO4J_SET = ("dbms.directories.", "dbms.default_listen_address", "dbms.default_advertised_address", "dbms.connector.",
              "dbms.routing.", "dbms.security.")


def neo4j_conf(work: str, state: dict) -> str:
    """The image's Neo4j configuration with this instance's own directories, listeners and security settings: bolt alone
    on 127.0.0.1, auth on, no CSV import from a file URL."""
    try:
        with open("/etc/neo4j/neo4j.conf", encoding="utf-8") as f:
            base = [ln.rstrip("\n") for ln in f if not ln.strip().startswith(_NEO4J_SET)]
    except OSError:
        base = []
    n, bolt = _path(work, "neo4j"), state["ports"]["bolt"]
    return "\n".join([*base, *(f"dbms.directories.{d}={n}/{d}" for d in ("data", "logs", "run", "import", "plugins")),
                      "dbms.default_listen_address=127.0.0.1", "dbms.default_advertised_address=127.0.0.1",
                      "dbms.connector.bolt.enabled=true", f"dbms.connector.bolt.listen_address=127.0.0.1:{bolt}",
                      f"dbms.connector.bolt.advertised_address=127.0.0.1:{bolt}", "dbms.connector.http.enabled=false",
                      "dbms.connector.https.enabled=false", "dbms.routing.enabled=false",
                      "dbms.security.auth_enabled=true", "dbms.security.allow_csv_import_from_file_urls=false", ""])


# ---------------------------------------------------------------- start


def _pid(pidfile: str, mark: str) -> int | None:
    """The live process `pidfile` names, when its command line holds `mark` (a pid a restarted pod gave another)."""
    try:
        with open(pidfile, encoding="utf-8") as f:
            pid = int(f.read().strip())
        with open(f"/proc/{pid}/cmdline", "rb") as f:
            return pid if mark.encode() in f.read() else None
    except (OSError, ValueError):
        return None


def _pg_bin() -> str:
    found = sorted(glob.glob("/usr/lib/postgresql/*/bin/postgres"),
                   key=lambda p: [int(x) for x in p.split("/")[4].split(".") if x.isdigit()])
    if not found:
        raise Exit(NO_INSTANCE, "no PostgreSQL in the image")
    return os.path.dirname(found[-1])


def _as_postgres() -> tuple[pwd.struct_passwd, Callable[[], None]]:
    user = pwd.getpwnam("postgres")

    def drop() -> None:
        os.setgid(user.pw_gid)
        os.setuid(user.pw_uid)
    return user, drop


def _neo4j_env(work: str) -> dict:
    env = dict(os.environ, NEO4J_CONF=_path(work, "neo4j/conf"))
    if os.path.isdir("/usr/lib/jvm/java-11-openjdk"):
        env["JAVA_HOME"] = "/usr/lib/jvm/java-11-openjdk"
    return env


def _stop(work: str) -> None:
    """What an earlier start left running: the API, Neo4j, PostgreSQL."""
    if (pid := _pid(_path(work, "bhapi.pid"), BINARY)) is not None:
        os.kill(pid, signal.SIGTERM)
    if os.path.isfile(_path(work, "neo4j/conf/neo4j.conf")):
        subprocess.run(["neo4j", "stop"], env=_neo4j_env(work), check=False)
    if os.path.isfile(PG_DATA + "/postmaster.pid"):
        _user, drop = _as_postgres()
        subprocess.run([_pg_bin() + "/pg_ctl", "-D", PG_DATA, "-m", "fast", "-w", "stop"], preexec_fn=drop, cwd="/",
                       check=False)


def _postgres(state: dict) -> None:
    pg, port, key = _pg_bin(), state["ports"]["postgres"], state["secrets"]["postgres"]
    user, drop = _as_postgres()
    if not os.path.isfile(PG_DATA + "/PG_VERSION"):
        os.makedirs(PG_DATA, mode=0o700, exist_ok=True)
        os.chown(PG_DATA, user.pw_uid, user.pw_gid)
        pwfile = PG_DATA + ".pw"
        _write_private(pwfile, key + "\n")
        os.chown(pwfile, user.pw_uid, user.pw_gid)
        try:
            subprocess.run([pg + "/initdb", "-D", PG_DATA, "-U", "bloodhound", "--pwfile", pwfile, "-E", "UTF8",
                            "--auth-host=scram-sha-256", "--auth-local=reject"], preexec_fn=drop, cwd="/", check=True)
        finally:
            os.unlink(pwfile)
    subprocess.run([pg + "/pg_ctl", "-D", PG_DATA, "-l", PG_DATA + "/magi.log", "-w", "-t", "60", "-o",
                    f"-p {port} -c listen_addresses=127.0.0.1 -c unix_socket_directories=", "start"],
                   preexec_fn=drop, cwd="/", check=True)
    made = PG_DATA + "/magi-database"
    if not os.path.isfile(made):
        subprocess.run([pg + "/createdb", "-h", "127.0.0.1", "-p", str(port), "-U", "bloodhound", "bloodhound"],
                       env=dict(os.environ, PGPASSWORD=key), cwd="/", check=True)
        _touch(made)


def _neo4j(work: str, state: dict) -> None:
    env, bolt = _neo4j_env(work), state["ports"]["bolt"]
    made = _path(work, "neo4j/initialised")
    if not os.path.isfile(made):
        subprocess.run(["neo4j-admin", "set-initial-password", state["secrets"]["neo4j"]], env=env, check=True)
        _touch(made)
    subprocess.run(["neo4j", "start"], env=env, check=True)
    end = time.monotonic() + BOLT_WAIT_S
    while True:
        try:
            socket.create_connection(("127.0.0.1", bolt), timeout=2).close()
            return
        except OSError:
            if time.monotonic() > end:
                raise
            time.sleep(2)


def start(work: str) -> None:
    starter = _path(work, "starter.pid")
    _write_private(starter, str(os.getpid()))
    try:
        _stop(work)
        state = configure(work)
        _postgres(state)
        _neo4j(work, state)
        with open(_path(work, "bloodhound-api.out"), "ab") as log:
            api = subprocess.Popen([BINARY, "-configfile", _path(work, "bloodhound.json")], stdin=subprocess.DEVNULL,
                                   stdout=log, stderr=subprocess.STDOUT, cwd=ROOT, start_new_session=True)
        _write_private(_path(work, "bhapi.pid"), str(api.pid))
    finally:
        os.unlink(starter)


def up(work: str) -> int:
    if not os.access(BINARY, os.X_OK):
        return NO_INSTANCE
    if ping(work) == 0:
        print("up")
        return 0
    if _pid(_path(work, "starter.pid"), work) is None:
        os.makedirs(work, mode=0o700, exist_ok=True)
        sys.stdout.flush()
        if os.fork() == 0:                     # the starter: its own session, its output in the work directory
            os.setsid()
            log = os.open(_path(work, "start.log"), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            os.dup2(os.open(os.devnull, os.O_RDONLY), 0)
            os.dup2(log, 1)
            os.dup2(log, 2)
            code = 1
            try:
                start(work)
                code = 0
            except (Exit, OSError, subprocess.SubprocessError, KeyError) as e:
                print(f"start failed: {e!r}", flush=True)
            finally:                           # the starter never returns into the verb's code
                os._exit(code)
    print("starting")
    return 0


# ---------------------------------------------------------------- client


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, "redirect refused", headers, fp)


_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())


def _state(work: str) -> dict:
    state = read_state(work)
    if state is None:
        raise Exit(DOWN, "no instance was started in this pod")
    return state


def _message(body: bytes) -> str:
    try:
        errors = json.loads(body).get("errors") or []
        said = "; ".join(str(e.get("message", "")) for e in errors if isinstance(e, dict)).strip()
    except (ValueError, AttributeError):
        said = ""
    return said or body.decode("utf-8", "replace").strip()


def retry_after(headers) -> int:
    """The whole seconds, at least 1, a 429's `headers` ask to wait: `Retry-After` in seconds, else `X-RateLimit-Reset`
    (the Unix time CE's limiter names) less now, else 1."""
    for name, since in (("Retry-After", 0.0), ("X-RateLimit-Reset", time.time())):
        try:
            return max(1, math.ceil(float(headers.get(name, "")) - since))
        except (ValueError, OverflowError):
            continue
    return 1


def _call(work: str, method: str, route: str, *, body=None, size: int | None = None, ctype: str = "application/json",
          token: str = "", timeout: float = CALL_S) -> bytes:
    """The answer's body, read up to one byte past `RESULT_MAX`; `Exit` for a refusal (`BUSY` for CE's rate limit), no
    answer or one too large."""
    headers = {"Content-Type": ctype, "Accept": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    if size is not None:
        headers["Content-Length"] = str(size)
    elif isinstance(body, dict):
        body = json.dumps(body).encode()
    url = f"http://127.0.0.1:{_state(work)['ports']['api']}{route}"
    req = urllib.request.Request(url, data=body, method=method, headers=headers)
    try:
        with _OPENER.open(req, timeout=timeout) as answer:
            data = answer.read(RESULT_MAX + 1)
    except urllib.error.HTTPError as e:
        if e.code == 429:
            raise Exit(BUSY, str(retry_after(e.headers))) from None
        said = _message(e.read(ERROR_MAX))
        raise Exit(REFUSED, f"HTTP {e.code}: {said}" if said else f"HTTP {e.code}", e.code) from None
    except (urllib.error.URLError, OSError) as e:
        raise Exit(DOWN, str(e)) from None
    if len(data) > RESULT_MAX:
        raise Exit(TOO_LARGE)
    return data


def _data(body: bytes):
    try:
        return json.loads(body).get("data")
    except (ValueError, AttributeError):
        raise Exit(REFUSED, "the API answered no JSON object") from None


def _login(work: str) -> str:
    try:
        got = _data(_call(work, "POST", "/api/v2/login", body={
            "login_method": "secret", "username": "admin", "secret": _state(work)["secrets"]["admin"]}))
    except Exit as e:
        if e.status in (401, 403):
            raise Exit(LOGIN) from None
        raise
    token = got.get("session_token") if isinstance(got, dict) else None
    if not isinstance(token, str) or not token:
        raise Exit(LOGIN)
    return token


def ping(work: str) -> int:
    try:
        url = f"http://127.0.0.1:{_state(work)['ports']['api']}/api/version"
        with _OPENER.open(urllib.request.Request(url, method="GET"), timeout=PING_S):
            return 0
    except Exit as e:
        return e.code
    except urllib.error.HTTPError:
        return 0                                   # any HTTP answer: the API is up
    except (urllib.error.URLError, OSError):
        return DOWN


def _one_line(text: str, width: int) -> str:
    line = "".join(c if c.isprintable() else " " for c in text)
    return line if len(line) <= width else line[:width - 1] + "…"


def graph_lines(data, width: int) -> list[str]:
    """One line per node, per edge and per literal, each cut to `width`. Nodes and edges are sorted, so that a later
    page of the same query reads on from an earlier one."""
    if not isinstance(data, dict):
        return []
    nodes, edges, literals = data.get("nodes"), data.get("edges"), data.get("literals")
    nodes = nodes if isinstance(nodes, dict) else {}
    edges = edges if isinstance(edges, list) else []
    literals = literals if isinstance(literals, list) else []

    def name(key) -> str:
        n = nodes.get(str(key))
        return str(n.get("label") or n.get("objectId") or key) if isinstance(n, dict) else str(key)

    def node(n: dict) -> str:
        kinds = n.get("kinds") if isinstance(n.get("kinds"), list) else []
        kind = n.get("kind") or (kinds[0] if kinds else "Node")
        return f"{kind} {n.get('label') or ''} {n.get('objectId') or ''}".strip() + (
            " [tier0]" if n.get("isTierZero") else "")

    def literal(v) -> str:
        if isinstance(v, dict) and "key" in v:
            value = v.get("value")
            return f"{v['key']}: {value if isinstance(value, str) else json.dumps(value)}"
        return json.dumps(v)

    lines = sorted(_one_line(node(n), width) for n in nodes.values() if isinstance(n, dict))
    lines += sorted(_one_line(f"{name(e.get('source'))} -[{e.get('kind') or e.get('label') or ''}]-> "
                              f"{name(e.get('target'))}", width) for e in edges if isinstance(e, dict))
    return lines + [_one_line(literal(v), width) for v in literals]


def query(work: str, offset: int, limit: int, width: int, cypher: str) -> None:
    token = _login(work)
    lines = graph_lines(_data(_call(work, "POST", "/api/v2/graphs/cypher", token=token,
                                    body={"query": cypher, "include_properties": False})), width)
    print(f"rows {len(lines)}")
    for line in lines[offset:offset + limit]:
        print(line)


def status(work: str) -> None:
    token = _login(work)
    print(f"BloodHound CE is up at http://127.0.0.1:{_state(work)['ports']['api']}, login admin, its password in "
          f"{_path(work, 'state.json')}")
    got = _data(_call(work, "GET", "/api/v2/file-upload", token=token))
    jobs = sorted((j for j in got if isinstance(j, dict) and isinstance(j.get("id"), int)),
                  key=lambda j: -j["id"]) if isinstance(got, list) else []
    print(f"upload jobs: {len(jobs)}" + (f", the latest {UPLOADS_SHOWN}:" if len(jobs) > UPLOADS_SHOWN else ""))
    for j in jobs[:UPLOADS_SHOWN]:
        code = j.get("status")
        said = UPLOAD_STATUS.get(code, f"status {code}") if isinstance(code, int) else f"status {code}"
        files = f", {j['total_files']} file(s)" if isinstance(j.get("total_files"), int) else ""
        note = f": {_one_line(str(j['status_message']), 160)}" if j.get("status_message") else ""
        print(f"- upload {j['id']} {said}{files}{note}")
    try:
        counts = graph_lines(_data(_call(work, "POST", "/api/v2/graphs/cypher", token=token,
                                         body={"query": COUNTS, "include_properties": False})), 120)
        print("objects: " + (", ".join(c.split(": ", 1)[-1] for c in counts) or "none"))
    except Exit as e:
        if e.code != REFUSED:
            raise
        print(f"objects: not counted ({_one_line(e.message, 160)})")


def load(work: str, path: str) -> None:
    if not os.path.isfile(path):
        raise Exit(REFUSED, f"no file {path} in the pod")
    ctype = "application/zip" if path.lower().endswith(".zip") else "application/json"
    token = _login(work)
    got = _data(_call(work, "POST", "/api/v2/file-upload/start", token=token, body={}))
    job = got.get("id") if isinstance(got, dict) else None
    if not isinstance(job, int):
        raise Exit(REFUSED, "the upload job was not started: CE named no job id")
    with open(path, "rb") as f:
        _call(work, "POST", f"/api/v2/file-upload/{job}", body=f, size=os.fstat(f.fileno()).st_size, ctype=ctype,
              token=token, timeout=UPLOAD_S)
    _call(work, "POST", f"/api/v2/file-upload/{job}/end", token=token, body={})
    print(f"upload {job} of {path} accepted: CE ingests it now")


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        return 2
    work, verb, rest = argv[0], argv[1], argv[2:]
    try:
        if verb in ("status", "load", "query"):
            _state(work)
        if verb == "up":
            return up(work)
        if verb == "ping":
            return ping(work)
        if verb == "start":
            start(work)
        elif verb == "status":
            status(work)
        elif verb == "load" and len(rest) == 1:
            load(work, rest[0])
        elif verb == "query" and len(rest) == 3:
            query(work, int(rest[0]), int(rest[1]), int(rest[2]), sys.stdin.read())
        else:
            return 2
    except Exit as e:
        print(e.message, file=sys.stdout if e.code in (REFUSED, BUSY) else sys.stderr)
        return e.code
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
