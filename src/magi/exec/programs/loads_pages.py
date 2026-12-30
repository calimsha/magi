"""What the pages of a web port ask for once a browser runs them: `python3 -I loads_pages.py CHROMIUM STARTS KEPT REACH SESSION
AGENT RATE LEAVES OUT BOUND=NUMBER...`.

A Chromium loads the pages of each origin of STARTS (addresses, a line each) that a script of KEPT (name, status, URL) was
served by, then presses what can be pressed on them. Its one way out is the door, a proxy of this program on loopback that
opens the browser's TLS and writes each request that leaves itself. So nothing but a read leaves, whatever sends it, a page,
a frame, a worker or the browser: `GET`, `HEAD`, and the `OPTIONS` a browser asks before a read. A request also stays where

- its host is neither the origin's nor one of REACH (`exec/pipelines.py::_reach`), or stands at addresses REACH denies alone;
- its path is one REACH forbids on that host, or signs the session out (LEAVES, a regular expression over path and query);
- the engagement's testing window has closed meanwhile (`until` of REACH).

What stays is answered here with an empty 204. What goes takes its turn at RATE a second, under AGENT, the browser's name
and a line each header sent beside it, and to the origin's own under the headers of the file SESSION (`-`: nobody), a cookie
the site set since in the place of the file's.

OUT gains a line a request as it is made, so a run that is stopped keeps what it listed: an object with `loaded`, the URL,
or `socket`, that of a WebSocket, none of which is opened. `elsewhere` stands on one whose host no page may lead to. No value of a
body is written, and none of SESSION: one that stands in a URL is `1` there.

The bounds: `seconds` of the whole run, `pages` loaded of an origin, `alike` of them that differ in a number alone, `presses` on
a page, `wait` seconds for a page to grow quiet, not counting those a request of it waits for its turn, `bytes` of a reply. The exit
status is 3 where a bound left a page unread, a request unsent or a line unwritten and where an origin answered no request, 1
where the browser does not run."""
import http.client
import http.server
import ipaddress
import json
import math
import os
import re
import select
import shutil
import signal
import socket
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any, cast
from urllib.parse import quote, unquote, urlsplit

READS = ("GET", "HEAD")
SECONDS = 10                    # of one connection and of one read
LONGEST = 3                     # times its `wait`: what a page is stayed with beyond it, in all, while requests of it wait for their turns
LINES = 400                     # written of what a page asks: one that asks without end leaves room for the others
SIZE = 16 * 1024 * 1024         # of OUT, which a later step reads whole
BODY = 256 * 1024               # read of a request's body, for its names
URL = 2000                      # the characters of an address that is listed or loaded
QUIET = 0.7                     # seconds since it loaded with nothing asked and nothing owed: the page has drawn
OVERRIDES = ("x-http-method", "x-http-method-override", "x-method-override")
# of a request or a reply, what is of one connection, and what the door says itself
HOPS = {"connection", "keep-alive", "proxy-connection", "proxy-authorization", "te", "trailer", "transfer-encoding", "upgrade",
        "host", "content-length", "accept-encoding", "if-none-match", "if-modified-since", "www-authenticate", "alt-svc"}
FLAGS = ("--headless=new", "--remote-debugging-pipe", "--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage", "--ignore-certificate-errors", "--no-first-run",
         "--proxy-bypass-list=<-loopback>", "--webrtc-ip-handling-policy=disable_non_proxied_udp",
         "--force-webrtc-ip-handling-policy=disable_non_proxied_udp", "--disable-quic",
         "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1", "--disable-background-networking", "--disable-component-update",
         "--disable-sync", "--disable-extensions", "--disable-default-apps", "--disable-domain-reliability", "--disable-breakpad", "--disable-client-side-phishing-detection", "--component-updater=disable-pings,url-source=http://127.0.0.1:9/",
         "--disable-features=NetworkTimeServiceQuerying,HttpsUpgrades,OptimizationHints,MediaRouter,Translate,AutofillServerCommunication,CertificateTransparencyComponentUpdater",
         "--blink-settings=imagesEnabled=false", "--js-flags=--max-old-space-size=512", "--renderer-process-limit=4")
# what a drawn page holds: where it stands, its links, its forms
LOOK = """(() => { const url = (x) => String(x || '').slice(0, 2100), to = (a) => a && URL.canParse(a, document.baseURI) ? new URL(a, document.baseURI) : location.href, of = (f, all) => ({
    method: String((f && f.getAttribute('method')) || 'GET'), action: url(to(f && f.getAttribute('action'))),
    fields: all.map((e) => String(e.getAttribute('name') || e.id || '')).filter(Boolean).slice(0, 60),
    types: all.map((e) => String(e.type || ''))});
  const inputs = [...document.querySelectorAll('input,select,textarea')].slice(0, 2000), forms = [...document.forms].slice(0, 50);
  const loose = inputs.filter((e) => !e.form);
  return JSON.stringify({at: url(location.href), links: [...document.links].slice(0, 2000).map((a) => url(a.href)),
    forms: [...forms.map((f) => of(f, inputs.filter((e) => e.form === f))), ...(loose.some((e) => e.type === 'password') ? [of(null, loose)] : [])]}) })()"""
# press the first thing that is none of `done`, told by what it is and says, or by its markup where it says nothing, with every number taken out; null: nothing is left
PRESS = """((done) => { const asks = 'button,summary,input[type=submit],input[type=button],input[type=image],[role=button],[role=tab],[role=menuitem],[onclick],a:not([href]),a[href^="#"],a[href^="javascript:"]';
  const every = [...document.querySelectorAll('body *')].slice(0, 5000);
  for (const e of every) {
    if (!e.matches(asks)) { if (e.matches('a[href],input,select,textarea,label,option') || getComputedStyle(e).cursor !== 'pointer'
      || (e.parentElement && getComputedStyle(e.parentElement).cursor === 'pointer')) continue }
    const said = [e.tagName, e.id, e.getAttribute('type'), e.getAttribute('name'), e.getAttribute('onclick'), String(e.innerText || e.value || e.getAttribute('aria-label') || e.title || '').slice(0, 60) || e.outerHTML].join('|').replace(/\\d+/g, '*').slice(0, 300);
    if (done.includes(said)) continue;
    const f = e.closest('form'); if (f) f.noValidate = true;
    setTimeout(() => e.click(), 0); return said }
  return null })"""


def origin_of(url):
    """(scheme, host, port) of an http(s) address, None for any other."""
    try:
        at = urlsplit(url)
        host, port = (at.hostname or "").rstrip("."), at.port
    except ValueError:
        return None
    return (at.scheme, host, port or (443 if at.scheme == "https" else 80)) if at.scheme in ("http", "https") and host else None


def spelled(origin):
    scheme, host, port = origin
    return f"{scheme}://{f'[{host}]' if ':' in host else host}" + ("" if port == (443 if scheme == "https" else 80) else f":{port}")


def address(text):
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return None
    return getattr(ip, "ipv4_mapped", None) or ip


def place(url):
    """What tells one kind of page from another: its path less every segment that holds a digit, its names, a script's own route."""
    at = urlsplit(url)
    return re.sub(r"[^/]*\d[^/]*", "*", at.path), tuple(sorted({p.partition("=")[0] for p in at.query.split("&")})), re.sub(r"\d+", "*", at.fragment)


def plain(path):
    """A path as a server may read it: decoded, without parameters, empty and dot segments (`docker/gateway/keeper.py`)."""
    for _ in range(4):
        path = unquote(path)
    out = []
    for part in path.replace("\\", "/").split("/"):
        part = part.partition(";")[0]
        if part == "..":
            del out[-1:]
        elif part not in ("", "."):
            out.append(part)
    return "/" + "/".join(out) + ("/" if out and path.endswith("/") else "")


def jar(text):
    """The cookies of a `Cookie` header, by name."""
    return dict(p.strip().partition("=")[::2] for p in text.split(";") if "=" in p)


def names_in(body, kind):
    """(the names a request's body holds, whether it is JSON, whether it holds a file)."""
    text = body.decode("utf-8", "replace")
    if "multipart/" in kind:
        heads = re.findall(r'(?i)^content-disposition:[^\r\n]*?[; ]name="([^"\r\n]*)"([^\r\n]*)', text, re.MULTILINE)
        return [n for n, _ in heads], False, any("filename" in rest for _, rest in heads)
    if "json" in kind or text[:1] in ("{", "["):
        try:
            held = json.loads(text)
        except (ValueError, RecursionError):
            return [], True, False
        return [*held] if isinstance(held, dict) else [], True, False
    return [unquote(p.partition("=")[0].replace("+", " ")) for p in text.split("&") if "=" in p], False, False


class Reach:
    """The hosts a page may reach beside its own origin's, and what is asked of none."""

    def __init__(self, given):
        self.nets, self.deny = ([ipaddress.ip_network(n) for n in given[k]] for k in ("nets", "deny"))
        self.names, self.deny_names, self.until = given["names"], given["deny_names"], given["until"]
        self.paths = {}
        for host, patterns in given["paths"].items():        # of the host by its name, and by each address it stands at
            for at in {host, *map(str, self._found(host))}:
                self.paths.setdefault(at, []).extend(re.compile(".*".join(map(re.escape, p.split("*"))), re.IGNORECASE | re.DOTALL) for p in patterns)

    @staticmethod
    def _found(host):
        try:
            return [cast(Any, address(str(x[4][0]).partition("%")[0])) for x in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)]
        except (OSError, ValueError):
            return []

    @staticmethod
    def _named(host, patterns):
        return any(host == p or p[:2] == "*." and (host == p[2:] or host.endswith(p[1:])) for p in patterns)

    def admits(self, host):
        """Whether a page may lead to `host`, as far as it says so itself: nothing is looked up."""
        ip = address(host)
        return not self._named(host, self.deny_names) and (
            any(ip in n for n in self.nets) and not any(ip in n for n in self.deny) if ip else self._named(host, self.names))

    def at(self, host):
        """The addresses `host` is asked at: an address at itself, a name at none of this machine or of its link."""
        return [host] if address(host) else [str(a) for a in self._found(host) if not (
            a.is_loopback or a.is_link_local or a.is_multicast or a.is_unspecified or any(a in n for n in self.deny))]

    def forbids(self, at, path):
        """Whether `path` is asked of none of `at`, the names and addresses a request goes to."""
        return any(p.fullmatch(x) for a in at for p in self.paths.get(a, ()) for x in (path, plain(path)))


class Visit:
    """A page being loaded or pressed: what the door hears meanwhile is its, and nothing of it is sent once the next one began."""

    def __init__(self, page):
        self.page, self.room = page, LINES


class Door(http.server.ThreadingHTTPServer):
    """The browser's way out, for the pages of one `origin` at a time. Its crawl looks a name up once and asks it at one address, the
    first that took a connection: no later answer of a name leads a page elsewhere."""
    daemon_threads, request_queue_size = True, 128

    def __init__(self, reach, session, agent, rate, leaves, out, most, home):
        super().__init__(("127.0.0.1", 0), Asked)
        self.reach, self.leaves, self.out, self.most, (self.agent, *headers) = reach, re.compile(leaves), out, most, agent.split("\n")
        self.shown = [("User-Agent", self.agent), *(tuple(h.split(": ", 1)) for h in headers)]
        self.given = [(k.strip(), v.strip()) for k, _, v in (x.partition(":") for x in session) if v.strip() and k.strip().lower() not in HOPS]
        self.cookies = jar(";".join(v for k, v in self.given if k.lower() == "cookie"))
        self.secret = set()
        for value in (*self.cookies.values(), *(w for k, v in self.given if k.lower() != "cookie" for w in v.split())):
            self.hide(value)
        self.every, self.next, self.lock = 1 / rate, 0.0, threading.Lock()
        self.visit, self.waits, self.owed, self.last, self.left, self.full = None, {}, 0, 0.0, False, False
        cert, key = os.path.join(home, "door.crt"), os.path.join(home, "door.key")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "2", "-subj",
                        "/CN=door", "-keyout", key, "-out", cert], check=True, capture_output=True)
        self.inner = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.inner.load_cert_chain(cert, key)
        self.outer = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        self.outer.check_hostname, self.outer.verify_mode = False, ssl.CERT_NONE
        self.outer.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
        self.outer.options |= getattr(ssl, "OP_LEGACY_SERVER_CONNECT", 0x4)
        self.outer.set_ciphers("ALL:@SECLEVEL=0")

    def handle_error(self, request, client_address):
        pass                                             # a connection the browser dropped

    def hide(self, value):
        """Keep `value` out of what is listed, unless it reads as a word or a number."""
        value = value.strip('"')
        if len(value) >= 16 or len(value) >= 6 and re.search("[A-Za-z]", value) and re.search("[0-9]", value):
            self.secret = self.secret | {value, unquote(value), quote(value, safe=""), quote(unquote(value), safe="")}      # another thread reads it

    def bare(self, text):
        for value in sorted(self.secret, key=len, reverse=True):
            text = re.sub(re.escape(value), "1", text, flags=re.IGNORECASE)
        return text

    def admits(self, host):
        """Whether a page may lead to `host` (`Reach.admits`)."""
        return host == self.origin[1] or self.reach.admits(host)

    def near(self, host):
        """The addresses `host` is asked at (`Reach.at`), one list for all who ask."""
        if host not in self.table:
            self.table.setdefault(host, self.reach.at(host))
        return self.table[host]

    def reached(self, near, port):
        """A connection to the first of `near` that takes one, which stands there alone from then on."""
        failed = None
        for ip in [*near]:
            try:
                sock = socket.create_connection((ip, port), SECONDS / len(near))
            except OSError as e:
                failed = e
                continue
            with self.lock:
                if ip in near:
                    near[:] = [ip]
                    sock.settimeout(SECONDS)
                    return sock
            sock.close()                                 # another request found another first
            return self.reached(near, port)
        raise failed or OSError("no address")

    def begin(self, origin):
        self.origin, self.table, self.answered, self.held = origin, {}, False, set()

    def turn_to(self, page):
        """Let the requests of `page` through from now on. Those of the page before that still wait are listed as they are, unsent."""
        with self.lock:
            self.visit, self.next = Visit(page) if page else None, min(self.next, time.monotonic() + self.every)
            unsent, self.waits = self.waits, {}
        self.left = self.left or bool(unsent)
        for visit, url, said in unsent.values():
            self.list(visit, url, **said)

    def list(self, visit, url, method="GET", fields=(), socket=False, **more):
        """Write the line of a request, the first of its method, place and names that was answered and the first that was not."""
        url, fields = self.bare(url), sorted({self.bare(f)[:200] for f in fields})[:60]
        key = (method, url.partition("?")[0], *sorted(p.partition("=")[0] for p in url.partition("?")[2].split("&")), "", *fields, socket, more.get("status") is not None)
        with self.lock:
            if key in self.held or visit.room <= 0 or len(url) > URL:
                return
            line = {"socket": url, "from": self.bare(visit.page)} if socket else {
                "loaded": url, "method": method if method.isalpha() else "POST", "page": self.bare(visit.page), "fields": fields}
            text = json.dumps(line | {k: v for k, v in more.items() if v not in (None, False, "")}) + "\n"
            if self.out.tell() + len(text) > SIZE:
                self.left = self.full = True
                return
            self.held.add(key)
            visit.room -= 1
            self.out.write(text)
            self.out.flush()

    def turn(self, request, *asked):
        """Wait for the turn of `request`; `asked`, its visit, its URL and what is said of it, stands among `waits` until it `goes`."""
        with self.lock:
            self.waits[request] = asked
            at = self.next = max(self.next + self.every, time.monotonic())
        time.sleep(max(0.0, at - time.monotonic()))

    def waiting(self):
        """Whether a request of the page in course waits for its turn."""
        with self.lock:
            return any(visit is self.visit for visit, *_ in self.waits.values())

    def goes(self, request, visit):
        """Whether `request` may be sent now: not once its page was left or the window closed. It waits on then, for `turn_to`."""
        with self.lock:
            return (self.visit is visit and (self.reach.until is None or time.time() < self.reach.until)
                    and self.waits.pop(request, None) is not None)

    def worn(self, headers, own):
        """The headers a request leaves with, of those the browser gave it."""
        out = [(k, v) for k, v in headers.items() if k.lower() not in HOPS and not k.lower().startswith(("sec-ch-", "user-agent"))]
        out += self.shown
        if own and self.given:
            said = {k.lower() for k, _ in self.given} - {"cookie"}
            out = [(k, v) for k, v in out if k.lower() not in said | {"cookie"}] + [(k, v) for k, v in self.given if k.lower() != "cookie"]
            if both := self.cookies | jar(headers.get("Cookie") or ""):
                out.append(("Cookie", "; ".join(f"{k}={v}" for k, v in both.items())))
        return out

    def quiet(self, drawn):
        return self.owed == 0 and time.monotonic() - max(self.last, drawn) >= QUIET


class Asked(http.server.BaseHTTPRequestHandler):
    """One connection of the browser's to the door."""
    protocol_version, timeout, tunnel = "HTTP/1.1", 120, None
    server: Any              # the `Door`

    def log_message(self, format, *args):
        pass

    def __getattr__(self, name):
        if name.startswith("do_"):
            return self.asked
        raise AttributeError(name)

    def do_CONNECT(self):
        """The browser asks for a tunnel to a host: it ends here, whatever goes through it."""
        self.connection.sendall(b"HTTP/1.1 200 OK\r\n\r\n")
        tls = self.connection.recv(1, socket.MSG_PEEK) == b"\x16"
        if tls:
            self.connection = self.server.inner.wrap_socket(self.connection, server_side=True)
        self.rfile, self.wfile = self.connection.makefile("rb"), cast(Any, socketserver)._SocketWriter(self.connection)
        self.tunnel, self.close_connection = origin_of(f"{'https' if tls else 'http'}://{self.path}"), False

    def asked(self):
        door = self.server
        with door.lock:
            door.owed, door.last = door.owed + 1, time.monotonic()
        self.owes = True
        try:
            self._asked(door)
        finally:
            self.paid()

    def paid(self):
        if self.owes:
            self.owes = False
            with self.server.lock:
                self.server.owed, self.server.last = self.server.owed - 1, time.monotonic()

    def _asked(self, door):
        at, visit = self.tunnel or origin_of(self.path), door.visit
        if at is None or visit is None:
            self.close_connection = True
            return self.stays()
        target = self.path if self.tunnel else "/" + "".join(self.path.split("/", 3)[3:])
        url, h = spelled(at) + target, self.headers
        length = int(h.get("Content-Length") or 0) if (h.get("Content-Length") or "0").isdecimal() else 0
        body = self.rfile.read(min(length, BODY))
        self.close_connection = length > BODY or "Transfer-Encoding" in h
        before = h.get("Access-Control-Request-Method") if self.command == "OPTIONS" else None      # no script can set it
        worn = [v.upper() for k, v in h.items() if k.lower().replace("_", "-") in OVERRIDES and v.upper() not in READS]
        method = worn[0] if worn and self.command in READS else before or self.command
        fields, is_json, has_file = names_in(body, (h.get("Content-Type") or "").lower())
        own = at == door.origin
        cookies = jar(h.get("Cookie") or "") if own else {}
        for name in cookies.keys() & door.cookies:       # the site set it again
            door.hide(cookies[name])
        said = {"method": method, "fields": fields, "json": is_json, "state": "upload" if has_file else "", "form": has_file}
        if not door.admits(at[1]):
            door.list(visit, url, elsewhere=True, **said)
            return self.stays()
        if method not in READS and before:
            return self.stays()                          # answered as the server might, so that the request itself is told
        path, _, query = target.partition("?")
        if method not in READS or door.leaves.search(f"{path}?{query}"):
            door.list(visit, url, **said)
            return self.stays()
        door.turn(self, visit, url, said)
        near = door.near(at[1])                          # behind the turn: a page may name hosts without end
        if not door.goes(self, visit):
            return self.stays()
        if not near or door.reach.forbids((at[1], *near), path):
            door.list(visit, url, elsewhere=not near, **said)
            return self.stays()
        if (h.get("Upgrade") or "").lower() == "websocket":
            door.list(visit, url, socket=True)
            return self.stays()
        try:
            self.begun = False
            self._goes(door, at, near, target, own, lambda **reply: before or door.list(visit, url, method=method, **reply))
        except (OSError, http.client.HTTPException, ValueError):
            self.close_connection = True
            if not self.begun:
                self.send_error(502)

    def _goes(self, door, at, near, target, own, told):
        """Send the request and pass its reply on, as far as `bytes` of it."""
        conn = http.client.HTTPConnection(at[1], at[2])
        try:
            conn.sock = door.reached(near, at[2])
            if at[0] == "https":
                conn.sock = door.outer.wrap_socket(conn.sock, server_hostname=at[1])
            conn.putrequest(self.command, target, skip_host=True, skip_accept_encoding=True)
            for name, value in (("Host", spelled(at).partition("://")[2]), *door.worn(self.headers, own), ("Accept-Encoding", "identity"), ("Connection", "close")):
                conn.putheader(name, value)
            conn.endheaders()
            reply = conn.getresponse()
            door.answered = door.answered or own
            size = reply.length if self.command != "HEAD" else None
            told(status=reply.status, length=size)
            self.begun = True
            self.send_response_only(reply.status, reply.reason)
            for name, value in reply.getheaders():
                if name.lower() not in HOPS:
                    self.send_header(name, value)
            none = self.command == "HEAD" or reply.status in (204, 304)
            if (whole := none or size is not None and size <= door.most) and not none:
                self.send_header("Content-Length", str(size))
            if not whole:
                self.send_header("Connection", "close")
                self.close_connection = True
            self.end_headers()
            if "event-stream" in (reply.headers.get("Content-Type") or ""):
                self.paid()                              # it may never end
            sent = 0
            while sent < door.most and (part := reply.read1(65536)):
                self.wfile.write(part)
                sent += len(part)
        except OSError:
            told(status=None)
            raise
        finally:
            conn.close()

    def stays(self):
        """Answer a request that does not leave: a page goes on as if it was done, and stands where it stood."""
        h = self.headers
        self.send_response_only(204)
        self.send_header("Cache-Control", "no-store")
        if origin := h.get("Origin"):
            for name, value in (("Allow-Origin", origin), ("Allow-Credentials", "true"), ("Allow-Methods", h.get("Access-Control-Request-Method")),
                                ("Allow-Headers", h.get("Access-Control-Request-Headers"))):
                if value:
                    self.send_header(f"Access-Control-{name}", value)
        self.end_headers()


class Lost(Exception):
    """The browser, or the page, does not answer."""


class Browser:
    """One Chromium over its debugging pipe, whose every connection goes to `port`."""

    def __init__(self, program, port, agent, home):
        self.home = tempfile.mkdtemp(dir=home)
        r, self.w = os.pipe()
        self.r, w = os.pipe()
        try:
            self.process = subprocess.Popen(
                ["bash", "-c", f'exec "$0" "$@" 3<&{r} 4>&{w}', program, *FLAGS, f"--proxy-server=http://127.0.0.1:{port}", f"--user-agent={agent}",
                 f"--user-data-dir={self.home}", "about:blank"], env=os.environ | {"TMPDIR": self.home}, pass_fds=(r, w), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        finally:
            os.close(r)
            os.close(w)
        self.buffer, self.replies, self.number, self.tab, self.session, self.drawn = b"", {}, 0, None, None, math.inf
        try:
            self.call("Browser.setDownloadBehavior", behavior="deny")
            self.call("Target.setAutoAttach", autoAttach=True, waitForDebuggerOnStart=True, flatten=True)
        except Lost:
            self.close()
            sys.exit(f"loads-pages: {program} does not start")

    def send(self, method, session=None, **params):
        self.number += 1
        try:
            os.write(self.w, json.dumps({"id": self.number, "method": method, "params": params} | ({"sessionId": session} if session else {})).encode() + b"\0")
        except OSError:
            raise Lost(method) from None
        return self.number

    def pump(self, seconds):
        """Read what the browser says within `seconds`; a dialog is answered as it opens, a window's too."""
        if not select.select([self.r], [], [], seconds)[0]:
            return
        if not (got := os.read(self.r, 1 << 20)):
            raise Lost("gone")
        *whole, self.buffer = (self.buffer + got).split(b"\0")
        for raw in whole:
            m = json.loads(raw)
            if "id" in m:
                self.replies[m["id"]] = m
            elif m["method"] == "Target.attachedToTarget":
                self.send("Page.enable", m["params"]["sessionId"])
                self.send("Runtime.runIfWaitingForDebugger", m["params"]["sessionId"])
            elif m["method"] == "Page.javascriptDialogOpening":
                self.send("Page.handleJavaScriptDialog", m["sessionId"], accept=True)
            elif m["method"] in ("Page.frameStartedLoading", "Page.frameStoppedLoading") and m["params"]["frameId"] == self.tab:
                self.drawn = math.inf if m["method"] == "Page.frameStartedLoading" else time.monotonic()
            elif m["method"] == "Inspector.targetCrashed" and m.get("sessionId") == self.session:
                raise Lost("crashed")

    def call(self, method, session=None, **params):
        n, end = self.send(method, session, **params), time.monotonic() + SECONDS
        while n not in self.replies:
            if time.monotonic() > end:
                raise Lost(method)
            self.pump(0.2)
        return self.replies.pop(n).get("result", {})

    def fresh(self):
        """Give the next page a tab of its own, the last one closed with what its page sends as it goes."""
        last, self.tab = self.tab, self.call("Target.createTarget", url="about:blank")["targetId"]
        if last:
            self.call("Target.closeTarget", targetId=last)
        self.session = self.call("Target.attachToTarget", targetId=self.tab, flatten=True)["sessionId"]
        self.call("Page.enable", self.session)

    def load(self, url):
        self.drawn = math.inf
        self.send("Page.navigate", self.session, url=url)

    def value(self, expression):
        """What `expression` gives in a world of its own on the page, where no script of the page's has changed a function."""
        frame = self.call("Page.getFrameTree", self.session).get("frameTree", {}).get("frame", {}).get("id")
        world = self.call("Page.createIsolatedWorld", self.session, frameId=frame).get("executionContextId")
        return self.call("Runtime.evaluate", self.session, expression=expression, contextId=world, returnByValue=True, userGesture=True).get("result", {}).get("value")

    def windows(self):
        """The addresses of the windows the page opened, each closed."""
        others = [t for t in self.call("Target.getTargets").get("targetInfos", ()) if t["type"] == "page" and t["targetId"] != self.tab]
        for t in others:
            self.send("Target.closeTarget", targetId=t["targetId"])
        return [t["url"] for t in others]

    def close(self):
        self.process.kill()
        self.process.wait()
        os.close(self.r)
        os.close(self.w)
        shutil.rmtree(self.home, ignore_errors=True)


class Crawl:
    """The pages of one origin: each kind loaded first, then pressed."""

    def __init__(self, door, origin, starts, bounds, end, browser):
        self.door, self.bounds, self.end, self.browser, self.new = door, bounds, end, None, browser
        self.loads, self.presses, self.seen, self.alike, self.pressed, self.left = [], [], set(), {}, {}, False
        door.begin(origin)
        for url in starts:
            self.queue(url)

    def queue(self, url):
        """List an address a page showed; one of the origin's own is loaded too, unless enough of its kind were."""
        url, _, route = url.partition("#")
        if len(url) > URL or not url.isprintable() or (at := origin_of(url)) is None:
            return
        url = url if urlsplit(url).path else urlsplit(url)._replace(path="/").geturl()
        whole = url + (f"#{route}" if route[:1] in ("/", "!") else "")
        if whole in self.seen:
            return
        self.seen.add(whole)
        if self.door.visit and self.door.admits(at[1]):
            self.door.list(Visit(self.door.visit.page), url)             # none of the room of what the page asks
        if at == self.door.origin and not self.door.leaves.search("?".join(urlsplit(url)[2:4])) \
                and self.alike.setdefault(place(whole), 0) < self.bounds["alike"]:
            self.alike[place(whole)] += 1
            self.loads.append(whole)

    def open(self, url):
        """Load `url` in place of the page before, what that one sends as it goes still told of it."""
        assert self.browser is not None
        self.browser.fresh()
        self.door.turn_to(url.partition("#")[0])
        self.browser.load(url)

    def settle(self, most):
        """Wait `most` seconds for the page to draw, less those of `spare` in which a request of it waits for its turn."""
        assert self.browser is not None
        self.door.last = now = time.monotonic()
        end = now + most
        while now < min(end, self.end) and not self.door.quiet(self.browser.drawn):
            self.browser.pump(0.1)
            was, now = now, time.monotonic()
            longer = min(now - was, self.spare) * self.door.waiting()
            end, self.spare = end + longer, self.spare - longer

    def look(self):
        """List what the drawn page holds, and take its links; where it stands now."""
        assert self.browser is not None
        for url in self.browser.windows():
            self.queue(url)
        held = json.loads(self.browser.value(LOOK) or "{}")
        for form in held.get("forms", ()):
            at = origin_of(form["action"])
            if at and self.door.admits(at[1]):
                self.door.list(self.door.visit, form["action"].partition("#")[0].partition("?")[0], method=form["method"].upper(), fields=form["fields"], form=True,
                               state="upload" if "file" in form["types"] else "login" if "password" in form["types"] else "")
        for link in held.get("links", ()):
            self.queue(link)
        return held.get("at", "")

    def visit(self, url, press):
        self.browser, self.spare = self.browser or self.new(), LONGEST * self.bounds["wait"]
        self.open(url)
        self.settle(self.bounds["wait"])
        at = self.look()
        if not press:
            if origin_of(at) == self.door.origin and place(url) not in self.pressed:
                self.pressed[place(url)] = []
                self.presses.append(url)
            return
        done = self.pressed[place(url)]
        while len(done) < self.bounds["presses"] and time.monotonic() < self.end:
            if (said := self.browser.value(f"{PRESS}({json.dumps(done)})")) is None:
                return
            done.append(str(said))
            self.settle(self.bounds["wait"] / 2)
            if (now := self.look()) != at:
                self.queue(now)
                self.open(url)
                self.settle(self.bounds["wait"])
        self.left = True                                 # a bound was met, of presses or of time

    def run(self):
        loaded = lost = 0
        while (self.loads and loaded < self.bounds["pages"] or self.presses) and time.monotonic() < self.end and lost < 5 and not self.door.full:
            press = not (self.loads and loaded < self.bounds["pages"])
            url = (self.presses if press else self.loads).pop(0)
            loaded += not press
            try:
                self.visit(url, press)
            except Lost as e:                            # a page that hangs, or that filled its memory: the next has a new browser
                lost, self.left = lost + 1, True
                print(f"{self.door.bare(url)}: the browser was lost ({e})", file=sys.stderr)
                if press:
                    self.presses.insert(0, url)
                self.close()
        self.door.turn_to(None)
        self.left = self.left or self.door.left or bool(self.loads or self.presses) or not self.door.answered
        print(f"{spelled(self.door.origin)}: {loaded} pages loaded, {len(self.loads)} left; {sum(map(len, self.pressed.values()))} presses, "
              f"{len(self.presses)} pages not pressed; {len(self.door.held)} lines{'' if self.door.answered else '; it answered no request'}", file=sys.stderr)

    def close(self):
        if self.browser:
            self.browser.close()
            self.browser = None


def lines(path):
    with open(path, encoding="utf-8", errors="replace") as f:
        return [x for x in f.read().splitlines() if x.strip()]


def main(program, starts, kept, reach, session, agent, rate, leaves, out, *bounds):
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(124))              # so that what is made below goes with the program
    began, bounds = time.monotonic(), {k: int(v) for k, v in (b.split("=") for b in bounds)}
    scripted = {origin_of(x.split("\t")[2]) for x in lines(kept) if x.count("\t") == 2}
    asked = {}
    for url in lines(starts):
        if (at := origin_of(url)) in scripted - {None}:
            asked.setdefault(at, []).append(url)
    with open(reach, encoding="utf-8") as f:
        reach = Reach(json.load(f))
    end = began + min(bounds["seconds"], max(0.0, reach.until - time.time()) if reach.until is not None else bounds["seconds"])
    home, left = tempfile.mkdtemp(prefix="loads-pages-"), False
    try:
        with open(out, "a", encoding="utf-8") as f:
            door = Door(reach, [] if session == "-" else lines(session), agent, float(rate), leaves, f, bounds["bytes"], home)
            threading.Thread(target=door.serve_forever, daemon=True).start()
            for n, (origin, urls) in enumerate(asked.items()):
                now = time.monotonic()
                crawl = Crawl(door, origin, urls, bounds, now + max(0.0, end - now) / (len(asked) - n),
                              lambda: Browser(program, door.server_port, door.agent, home))
                try:
                    crawl.run()
                finally:
                    crawl.close()
                left = left or crawl.left
            door.shutdown()
    finally:
        shutil.rmtree(home, ignore_errors=True)
    sys.exit(3 if left else 0)


if __name__ == "__main__":
    main(*sys.argv[1:])
