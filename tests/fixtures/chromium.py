"""A stand-in for the pod's Chromium as `exec/programs/loads_pages.py` drives it. It answers over the debugging
pipe, renders nothing and runs no script: it sends the requests a table lists for each page, all through the proxy its
command line names."""
import json
import sys
from pathlib import Path
from typing import Any

# A page sends `asks` when drawn, after `late` seconds, `presses[n]` at the n-th press and `leaves` as its tab closes.
# With `at_once` it waits for no answer, with `hang` it answers nothing. A request is [method, URL, headers, body].
PROGRAM = r'''
import http.client, json, os, socket, ssl, sys, threading, time
from urllib.parse import urlsplit
PAGES = json.loads(open(TABLE).read())
proxy = next(a for a in sys.argv if a.startswith("--proxy-server=")).rpartition(":")[2]
at, held, left = "", {}, []
def ask(method, url, headers={}, body=""):
    u = urlsplit(url)
    port = u.port or (443 if u.scheme == "https" else 80)
    s = socket.create_connection(("127.0.0.1", int(proxy)), 20)
    target = url
    if u.scheme == "https" or "Upgrade" in headers:
        s.sendall(f"CONNECT {u.hostname}:{port} HTTP/1.1\r\n\r\n".encode())
        s.recv(4096)
        target = url.partition(u.netloc)[2] or "/"
        if u.scheme == "https":
            c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT); c.check_hostname = False; c.verify_mode = ssl.CERT_NONE
            s = c.wrap_socket(s, server_hostname=u.hostname)
    head = {"Host": u.netloc, "User-Agent": "HeadlessChrome", "sec-ch-ua": "HeadlessChrome", **headers, "Content-Length": len(body.encode())}
    s.sendall(f"{method} {target} HTTP/1.1\r\n".encode() + "".join(f"{k}: {v}\r\n" for k, v in head.items()).encode() + b"\r\n" + body.encode())
    reply = http.client.HTTPResponse(s, method=method)
    reply.begin()
    to = reply.headers.get("Location")
    reply.read()
    if to and to.startswith("http"):
        ask("GET", to)
def say(m):
    os.write(4, json.dumps(m).encode() + b"\0")
def draw(page):
    time.sleep(page.get("late", 0))
    asked = [threading.Thread(target=ask, args=a, daemon=True) for a in page.get("asks", ())]
    for one in asked:
        one.start()
        page.get("at_once") or one.join()
    say({"method": "Page.frameStoppedLoading", "params": {"frameId": "t"}})
def answer(m):
    global at, held, left
    p = m["params"]
    if m["method"] == "Target.closeTarget":
        for a in held.get("leaves", ()):
            ask(*a)
    if m["method"] == "Page.navigate":
        at, held = p["url"], PAGES.get(p["url"]) or PAGES.get(p["url"].rstrip("/"), {})
        left = [*held.get("presses", ())]
        threading.Thread(target=draw, args=(held,), daemon=True).start()
    if m["method"] == "Runtime.evaluate":
        if held.get("hang"):
            return None
        if p["expression"].startswith("((done)"):
            if not left:
                return {"result": {"value": None}}
            for a in left.pop(0):
                ask(*a)
            return {"result": {"value": f"thing {len(left)}"}}
        return {"result": {"value": json.dumps({"at": at, "links": held.get("links", []), "forms": held.get("forms", [])})}}
    return {"targetId": "t", "sessionId": "s", "executionContextId": 1, "targetInfos": []}
buffer = b""
while got := os.read(3, 1 << 20):
    *whole, buffer = (buffer + got).split(b"\0")
    for raw in whole:
        m = json.loads(raw)
        if (said := answer(m)) is not None:
            say({"id": m["id"], "result": said})
'''


def install(bins: Path, pages: dict[str, Any]) -> None:
    """Put the stand-in into the directory `bins` as `chromium`, with `pages` by address."""
    table = bins / "chromium.json"
    table.write_text(json.dumps(pages))
    (bins / "chromium.py").write_text(PROGRAM.replace("TABLE", repr(str(table)), 1))
    (bins / "chromium").write_text(f'#!/bin/bash\nexec {sys.executable} -I {bins}/chromium.py "$@"\n')
    (bins / "chromium").chmod(0o755)
