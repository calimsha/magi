"""What web servers answer for the pages of content/pipelines/exposed-files.tsv: `LEFT` is one on which every file lies,
`WALLS` are those that answer every path alike.

Run as a program, `exposed_site.py PORT` serves them on the ports from PORT on, `LEFT` first, and prints a line a
request: the port, the method and the path."""
from __future__ import annotations

import http.server
import sys
import threading

SECRET = "hunter2-of-the-remote"
Reply = tuple[int, str, bytes]      # status, content type, body

_TEXT, _BYTES, _HTML, _JSON = "text/plain", "application/octet-stream", "text/html", "application/json"
LEFT: dict[str, Reply] = {path: (200, kind, body) for path, kind, body in (
    ("/.git/config", _BYTES, f'[core]\n\tbare = false\n[remote "origin"]\n\turl = https://ci:{SECRET}@git.example/x.git\n'.encode()),
    ("/.git/HEAD", _BYTES, b"ref: refs/heads/main\n"),
    ("/.svn/wc.db", _BYTES, b"SQLite format 3\0" + b"\0" * 80 + b"CREATE TABLE WCROOT (id INTEGER)"),
    ("/.svn/entries", _TEXT, b"10\n\ndir\n31\nsvn://svn.example/x/trunk\n"),
    ("/.hg/hgrc", _TEXT, b"[paths]\ndefault = https://hg.example/x\n"),
    ("/.git-credentials", _TEXT, b"https://ci:x@github.com\n"),
    ("/.npmrc", _BYTES, b"//registry.npmjs.org/:_authToken=npm_x\n"),
    ("/.htpasswd", _TEXT, b"admin:$apr1$x$y\n"),
    ("/appsettings.json", _JSON, b'{"ConnectionStrings": {"Main": "Server=db;Password=x"}}'),
    ("/.DS_Store", _BYTES, b"\0\0\0\x01Bud1\0\0\x10\0"),
    ("/server-status", _HTML, b"<html><h1>Apache Server Status for x</h1><dl><dt>Server Version: Apache/2.4</dt></dl></html>"),
    ("/.env", _BYTES, b"# the shop\r\n\r\nSTRIPE_KEY=sk_x\r\n"),
    ("/.env.local", _TEXT, b"export DB_PASSWORD='x'\n"),
    ("/.env.production", _TEXT, b"NODE_ENV = production\n"),
    ("/.env.bak", _TEXT, b"APP_KEY=\n"),
    ("/web.config", "text/xml", b'\xef\xbb\xbf<?xml version="1.0"?>\r\n<!-- x -->\r\n<configuration>\r\n<system.webServer/></configuration>'),
    ("/docker-compose.yml", _TEXT, b"services:\n  db:\n    image: postgres:16\n"),
    ("/config.json", _JSON, b'{"db": {"host": "db", "dbPassword": "x-of-the-db"}}'),
    ("/backup.zip", "application/zip", b"PK\x03\x04\x14\0" + b"\0" * 900),
    ("/www.zip", _BYTES, b"PK\x03\x04\x14\0"),
    ("/backup.tar.gz", "application/gzip", b"\x1f\x8b\x08\0\0\0"),
    ("/backup.sql", _BYTES, b"-- MySQL dump 10.13  Distrib 8.0.36\n--\n" + b"-- x\n" * 2000),
    ("/dump.sql", _TEXT, b"--\n-- PostgreSQL database dump\n--\n\nSET statement_timeout = 0;\n"),
    ("/database.sql", _TEXT, b"SET NAMES utf8;\nDROP TABLE IF EXISTS `users`;\n"),
    ("/phpinfo.php", _HTML, b'<html><h1 class="p">PHP Version 8.3.1</h1><tr><td class="e">System </td><td class="v">Linux </td></tr></html>'),
    ("/info.php", _HTML, b'<html><h1 class="p">PHP Version 7.4.0</h1><tr><td class="e">System </td><td class="v">Linux </td></tr></html>'),
    ("/actuator", _JSON, b'{"_links":{"self":{"href":"http://x/actuator"},"heapdump":{"href":"http://x/actuator/heapdump"}}}'))}
WALLS: dict[str, Reply] = {
    "page": (200, _HTML, (b"<!DOCTYPE html><html><head><title>Welcome</title></head><body><h1>Welcome</h1>"
                         b"<p>Our configuration of services: images, backup and SQL dumps, PHP Version 8 and each PHP Extension.</p></body></html>")),
    "application": (200, _HTML, (b'<!doctype html><html lang="en"><head><script>window.ENV={"API_URL":"/api","clientSecret":"public-of-x"};\n'
                                b'NODE_ENV="production"</script><script type="module" src="/assets/index.js"></script></head>'
                                b'<body><div id="root"></div></body></html>')),
    "sign-in": (302, _HTML, b'<html><body>Object moved to <a href="/login">here</a></body></html>'),
    "json": (200, _JSON, b'{"error":{"code":"NotFound","message":"no such resource","secret":"none"},"_links":{"self":{"href":"/"}}}'),
    "words": (200, _TEXT, b"OK\n")}


def _serve(port: int, wall: Reply | None) -> None:
    class Site(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            print(port, self.command, self.path, flush=True)
            status, kind, body = wall or LEFT.get(self.path, (404, _HTML, b"<html>not found</html>"))
            self.send_response(status)
            self.send_header("Content-Type", kind)
            self.send_header("Accept-Ranges", "bytes")
            self.send_header("Content-Length", str(len(body)))
            if status == 302:
                self.send_header("Location", "/login")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        do_HEAD = do_GET

        def log_message(self, format: str, *args: object) -> None:
            pass
    threading.Thread(target=http.server.ThreadingHTTPServer(("0.0.0.0", port), Site).serve_forever).start()


if __name__ == "__main__":
    for n, reply in enumerate((None, *WALLS.values())):
        _serve(int(sys.argv[1]) + n, reply)
