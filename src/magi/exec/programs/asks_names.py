"""Which names a web port answers in a way of its own: `python3 -I asks_names.py ENDPOINT NAMES WORDS NEVER FRONT REFUSING
RATE THREADS AGENT TABLE FOUND`.

One GET of `/` a name, each on a connection of its own to the one address of ENDPOINT (`host:port`), the name in the `Host`
header and, over TLS, in the handshake, under AGENT, the browser's name and a line each header sent beside it; no redirect
is followed. NAMES holds the names the map gives the host, a line each: `*.<domain>` stands for each of WORDS under it. A
name a pattern of NEVER matches whole is not asked, nor is any of a domain whose every name one matches. FRONT is httpx's
word on the port: its scheme, and whether a CDN or a firewall answers there for others, which is not asked.

An answer is compared with those to names of the same domain that cannot exist, once the name asked for is taken out of
both: its status, where it redirects and its words. What those answers do not share among themselves (a token, the time) is
what one more may hold of its own. A name that differs is asked again, and so is one with no answer.

TABLE has a line a name: `differs`, `same`, `no answer`, or `not asked:` and why; `baseline` is a name that cannot exist. The
name of ENDPOINT is `known` where it differs: the runs on the port ask by it, so its page is worked without this one.
FOUND holds those in state `differs`, in the form ffuf writes. The program fails, and leaves no TABLE, where the answers tell
nothing: nobody answers, every name is refused (REFUSING), or a name that cannot exist is answered otherwise than it was."""
import http.client
import json
import re
import socket
import ssl
import sys
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from typing import Any, NamedTuple, NoReturn, cast

SECONDS = 10                    # of one connection and of one read; twice that for a whole answer
BYTES = 512 * 1024              # read of an answer
EACH = 200                      # the names asked between two looks at one that cannot exist
MOST = 0.1                      # the share of the names that may differ: past it nothing tells one from another
NOBODY = ("magi-not-here-7f3a9c", "magi-nothing-goes-by-this-name-41d8e2b0", "mnh-5c")
NAME = re.compile(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+")
WORD = re.compile(r"""[^\s<>"'=]+""")
COLUMNS = ("host", "port", "name", "status", "length", "location", "state")


class Answer(NamedTuple):
    status: int
    length: int
    location: str
    text: str = ""                  # lower case, less the name asked for, as `place` is `location`
    place: str = ""


def fails(why) -> NoReturn:
    sys.exit(f"asks-names: {why}")


class Port:
    """The web port asked: its one address, its scheme and the pace of what is asked of it."""

    def __init__(self, endpoint, seen, name, rate, agent):
        host, _, port = endpoint.rpartition(":")
        self.host, self.port, (agent, *headers) = host, int(port), agent.split("\n")
        self.shown = [("User-Agent", agent), *(h.split(": ", 1) for h in headers)]
        self.address = cast("tuple[str, int]", socket.getaddrinfo(host.strip("[]"), self.port, type=socket.SOCK_STREAM)[0][4][:2])
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        self.context.check_hostname, self.context.verify_mode = False, ssl.CERT_NONE
        self.context.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
        self.context.options |= getattr(ssl, "OP_LEGACY_SERVER_CONNECT", 0x4)
        self.context.set_ciphers("ALL:@SECLEVEL=0")
        self.every, self.next, self.lock = 1 / rate, 0.0, threading.Lock()
        schemes = [str(x.get("url", "")).partition("://")[0] for x in seen]
        self.tls = schemes[0] == "https" if schemes else self._speaks_tls(name)
        self.suffix = "" if self.port == (443 if self.tls else 80) else f":{self.port}"
        self.url = f"{'https' if self.tls else 'http'}://{host}{self.suffix}/"

    def _speaks_tls(self, name):
        with socket.create_connection(self.address, SECONDS) as sock:
            try:
                self.context.wrap_socket(sock, server_hostname=name).close()
                return True
            except ssl.SSLError as e:
                return (e.reason or "").startswith(("TLSV1", "SSLV3"))      # an alert: TLS that takes no such name
            except OSError:
                return False

    def ask(self, name):
        """The port's answer to `name`; None for none."""
        with self.lock:
            at = self.next = max(self.next + self.every, time.monotonic())
        time.sleep(max(0.0, at - time.monotonic()))
        conn, until = http.client.HTTPConnection(self.host, self.port), time.monotonic() + 2 * SECONDS
        try:
            conn.sock = socket.create_connection(self.address, SECONDS)
            if self.tls:
                conn.sock = self.context.wrap_socket(conn.sock, server_hostname=name)
            conn.putrequest("GET", "/", skip_host=True, skip_accept_encoding=True)
            for header, value in (("Host", name + self.suffix), *self.shown, ("Accept", "*/*"),
                                  ("Accept-Encoding", "identity"), ("Connection", "close")):
                conn.putheader(header, value)
            conn.endheaders()
            reply, body = conn.getresponse(), b""
            while len(body) < BYTES and time.monotonic() < until and (part := reply.read1(65536)):
                body += part
        except (OSError, http.client.HTTPException, ValueError):
            return None
        finally:
            conn.close()
        location = reply.headers.get("Location", "")
        return Answer(reply.status, len(body), location, body.decode("utf-8", "replace").lower().replace(name, ""),
                      location.lower().replace(name, ""))


def words(text, label):
    """The words of `text`, but `label` alone: a page may write the name asked for by its first label."""
    found = Counter(WORD.findall(text))
    found.pop(label, None)
    return found


class Baseline:
    """What the port answers to names that cannot exist: `answers`, empty where it answers none of them."""

    def __init__(self, answers):
        self.answers = answers

    def same(self, answer, name):
        """Whether `answer`, to `name`, is one of these, `name` taken out of them too."""
        if answer is None or not self.answers:
            return answer is None and not self.answers
        if all((answer.status, answer.place) != (a.status, a.place.replace(name, "")) for a in self.answers):
            return False
        texts = [a.text.replace(name, "") for a in self.answers]
        if answer.text in texts:
            return True
        label = name.partition(".")[0]
        held, base = words(answer.text, label), [words(t, label) for t in texts]
        shared = base[0]
        for other in base[1:]:
            shared = shared & other
        return not shared - held and (held - shared).total() <= max((w - shared).total() for w in base)


def compared(port, domain, known, guessed, refusing, threads, told):
    """Name -> (its answer less its text, its state) of each name asked of `domain`. `told` holds the status a name that cannot
    exist got (None: no answer) of each domain a name differed in: there it is what the port gives an unknown name, and
    refuses nobody."""
    nobody = [f"{word}.{domain}" for word in NOBODY]
    first = [port.ask(n) for n in nobody]
    if any(first) and not all(first):
        fails("a name that cannot exist is answered at one time and not at another")
    base = Baseline([a for a in first if a])
    if len({(a.status, a.place) for a in base.answers}) > 1:
        fails("names that cannot exist are not answered alike")
    out = {n: (a, "baseline") for n, a in zip(nobody, first)}

    def look(name):
        answer = port.ask(name)
        state = "no answer" if answer is None else "same" if base.same(answer, name) else "differs"
        return answer and answer._replace(text=""), state

    def steady():
        return any(base.same(port.ask(n), n) for n in nobody[:2])

    with ThreadPoolExecutor(threads) as pool:
        def asked(names):
            out.update(zip(names, pool.map(look, names)))
        asked(known)
        usual = base.answers[0].status if base.answers else None
        if usual in (None, *refusing) and usual not in told and all(out[n][1] != "differs" for n in known):
            fails(f"every name is refused ({usual})" if base.answers else "no name is answered")
        for at in range(0, len(guessed), EACH):
            asked(guessed[at:at + EACH])
            if not steady():
                fails("a name that cannot exist is no longer answered as it was: the port began to refuse, or changed")
        differ = [n for n, (_, state) in out.items() if state == "differs"]
        if len(differ) > len(known) + 20 + MOST * len(guessed):
            fails("too many names are answered in a way of their own to tell one from another")
        asked(differ + [n for n, (_, state) in out.items() if state == "no answer" and base.answers])
    if not steady():
        fails("a name that cannot exist is no longer answered as it was")
    if any(state == "differs" for _, state in out.values()):
        told.add(usual)
    return out


def field(text):
    return "".join(c if c.isprintable() else "%%%02X" % ord(c) for c in str(text))


def lines(path):
    with open(path, encoding="utf-8", errors="replace") as f:
        return [line.strip() for line in f if line.strip()]


def main(endpoint, names, list_of, never, front, refusing, rate, threads, agent, table, found):
    endpoint, seen, given = lines(endpoint)[0], [json.loads(x) for x in lines(front)], lines(names)
    at = endpoint.rpartition(":")[::2]
    rows: list[Any] = []
    results, told, port = [], set(), None
    if any(x.get("cdn_type") in ("cdn", "waf") for x in seen):
        rows, given = [(*at, "", "", "", "", "not asked: behind a cdn")], []
    barred, spent = re.compile("|".join(f"(?:{x})" for x in lines(never)) or r"(?!)"), set()
    for domain in [n.removeprefix("*.") for n in given if n.startswith("*.")]:
        known = [n for n in given if n == domain or n.endswith(f".{domain}") and not n.startswith("*.")]
        asked = {False: [], True: []}                     # a name of the map, or one of the list
        for name in dict.fromkeys((*known, *(f"{w.lower()}.{domain}" for w in lines(list_of)))):
            if name in spent or not NAME.fullmatch(name):
                continue
            spent.add(name)
            if barred.fullmatch(name):
                rows.append((*at, name, "", "", "", "not asked: out of scope"))
            else:
                asked[name not in known].append(name)
        if barred.fullmatch(f"{NOBODY[0]}.{domain}"):
            continue
        try:
            port = port or Port(endpoint, seen, (asked[False] or [f"{NOBODY[0]}.{domain}"])[0], float(rate), agent)
        except OSError as e:
            fails(f"{endpoint} takes no connection: {e}")
        for name, (answer, state) in compared(port, domain, asked[False], asked[True], {int(x) for x in refusing.split(",")},
                                              int(threads), told).items():
            state = "known" if state == "differs" and name == at[0] else state
            rows.append((*at, name, *(answer[:3] if answer else ("", "", "")), state))
            if state == "differs":
                results.append({"url": port.url, "host": name, "status": answer.status, "length": answer.length,
                                "redirectlocation": answer.location})
    if results:
        with open(found, "w", encoding="utf-8") as f:
            json.dump({"commandline": "asks-names", "results": results}, f)
    with open(table, "w", encoding="utf-8") as f:
        f.writelines("\t".join(map(field, row)) + "\n" for row in (COLUMNS, *rows))


if __name__ == "__main__":
    main(*sys.argv[1:])
