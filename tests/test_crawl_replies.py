"""What `ext-js` reads of its crawl's stored replies (`content/families.yaml`), through the pipeline's own command.
python3 and the shell are real; httpx, katana and trufflehog are stand-ins that write what the real ones write."""
import json
from pathlib import Path

import pytest
from fixtures.autoingest import Worker
from fixtures.scope import scope_check

from magi.exec.pipelines import Built, Plan, Policy, Seed, load_pipelines, plan
from magi.ingest import ingest
from magi.state import families
from magi.state import rows as RW

JAVA = ("java.lang.IllegalStateException: no cart\n\tat com.shop.Cart.&lt;init&gt;(Cart.java:41)\n"
        "\tat java.base/java.lang.Thread.run(Thread.java:833)\n")
PYTHON = 'Traceback (most recent call last):\n  File "/srv/app.py", line 7, in index\n    return 1 / 0\nZeroDivisionError: x\n'
LISTING = ('<html>\r\n<head><title>Index of /files/</title></head>\r\n<body>\r\n<h1>Index of /files/</h1><hr><pre>'
           '<a href="../">../</a>\r\n<a href="a.sql">a.sql</a>  01-Dec-2026 10:00  12\r\n</pre><hr></body></html>')
DJANGO = ('<footer id="explanation">\n    <p>\n      You’re seeing this error because you have <code>DEBUG = True</code> in your\n'
          '      Django settings file.</p></footer>')
SHAPES = {
    "java": (JAVA, "error-text"),
    "java-json": (json.dumps({"status": 500, "trace": JAVA}), "error-text"),
    "java-jar": ("at a.b.C.d(C.java:1) ~[spring-web-5.3.jar!/:5.3]<br/>\n\tat a.b.E.f(Unknown Source)", "error-text"),
    "dotnet": (("   at Shop.Cart.Add(String sku, Int32 n) in C:\\src\\Cart.cs:line 12\r\n"
               "   at Shop.Pages.&lt;Get&gt;d__7.MoveNext()\r\n"), "error-text"),
    "aspnet": (("[HttpException (0x80004005): no]\r\n   System.Web.UI.Page.HandleError(Exception e) +11759\r\n"
               "   System.Web.UI.Page.ProcessRequest() +80\r\n"), "error-text"),
    "node": ("TypeError: x\n    at Cart.add (/srv/app/cart.js:12:9)\n    at node:internal/process/task_queues:95:5\n",
             "error-text"),
    "express": (("<pre>Error: x<br> &nbsp; &nbsp;at /srv/app/index.js:9:11<br> &nbsp; &nbsp;at Layer.handle [as handle_request] "
                "(/srv/app/node_modules/express/lib/router/layer.js:95:5)</pre>"), "error-text"),
    "node-windows": ("    at f (C:\\Program Files\\app\\a.js:1:2)\r\n    at async g (file:///C:/app/b.mjs:3:4)", "error-text"),
    "python": (PYTHON, "error-text"),
    "python-html": ("<pre>" + PYTHON.replace('"', "&quot;") + "</pre>", "error-text"),
    "python-json": (json.dumps({"detail": PYTHON}), "error-text"),
    "php-trace": (("PHP Fatal error:  Uncaught Exception: x in /srv/a.php:3\nStack trace:\n#0 /srv/b.php(12): f('a')\n#1 {main}\n"
                  "  thrown in /srv/a.php on line 3"), "error-text"),
    "php-html": (("<br />\n<b>Warning</b>:  include(<a href='x'>x</a>): Failed to open stream in <b>/srv/a.php</b> on line "
                 "<b>3</b><br />"), "error-text"),
    "php-json": ('{"trace": [{"file": "/srv/a.php", "line": 3, "function": "f", "class": "A"}, {"file": "/srv/b.php"}]}',
                 "error-text"),
    "ruby": ("app.rb:3:in `/': divided by 0 (ZeroDivisionError)\n\tfrom app.rb:3:in `block in <main>'\n", "error-text"),
    "ruby-3.4": ("/srv/app.rb:3:in 'Cart#add': x\n/srv/gems/rack.rb:9:in 'Rack::X#call'\n", "error-text"),
    "go": ("goroutine 18 [running]:\nmain.handler({0x7a1, 0xc0001})\n\t/srv/main.go:14 +0x1d\n", "error-text"),
    "nginx": (LISTING, "listing"),
    "apache": (('<html>\n <head>\n  <title>Index of /b</title>\n </head>\n <body>\n<h1>Index of /b</h1>\n  <table>\n   <tr><th '
               'valign="top"><img src="/icons/blank.gif" alt="[ICO]"></th><th><a href="?C=N;O=D">Name</a></th></tr>'), "listing"),
    "apache-plain": ("<head>\n  <title>Index of /</title>\n </head>\n <body>\n<h1>Index of /</h1>\n<ul><li><a href=\"a/\"> a/</a>",
                     "listing"),
    "lighttpd": (('<title>Index of /</title>\n<style>a{}</style></head>\n<body>\n<h2>Index of /</h2>\n<div class="list">\n<table '
                 'summary="Directory Listing" cellpadding="0"><tr class="d"><td class="n"><a href="../">..</a>/</td>'), "listing"),
    "python-listing": (("<title>Directory listing for /</title>\n</head>\n<body>\n<h1>Directory listing for /</h1>\n<hr>\n<ul>\n"
                       '<li><a href="a">a</a></li>'), "listing"),
    "tomcat": (('<title>Directory Listing For [/x/]</title>\r\n<style>h1 {}</style>\r\n</head>\r\n<body>\r\n<h1>Directory Listing For '
               '[/x/] - <a href="/"><b>Up To [/]</b></a></h1>\r\n<hr class="line">\r\n<table width="100%">'), "listing"),
    "jetty": ('<title>Directory: /</title>\n</head>\n<body>\n<h1 class="title">Directory: /</h1>\n<table class="listing">', "listing"),
    "iis": (('<html><head><title>h1 - /b/</title></head><body><H1>h1 - /b/</H1><hr>\r\n\r\n<pre><A HREF="/">[To Parent Directory]</A>'
            '<br><br> 12/1/2026  3:04 PM        &lt;dir&gt; <A HREF="/b/x/">x</A><br>'), "listing"),
    "iis-root": ('<H1>h1 - /</H1><hr>\r\n\r\n<pre> 12/1/2026  3:04 PM        &lt;dir&gt; <A HREF="/x/">x</A><br>', "listing"),
    "serve-index": ('<h1><a href="/">~</a> / </h1>\n      <ul id="files" class="view-tiles"><li><a href="/a">', "listing"),
    "caddy": ('<a href="?sort=namedirfirst&order=desc" class="icon">', "listing"),
    "go-listing": ('<!doctype html>\n<meta name="viewport" content="width=device-width">\n<pre>\n<a href="a">a</a>\n</pre>\n', "listing"),
    "store": ('<?xml version="1.0" encoding="UTF-8"?>\n<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Name>b', "listing"),
    "werkzeug": ('<script>\n      var CONSOLE_MODE = false,\n          EVALEX = true,\n          EVALEX_TRUSTED = false,', "debug"),
    "django": (DJANGO, "debug"),
    "phpinfo": ('<tr><td class="e">System </td><td class="v">Linux h1 </td></tr>\n<tr><td class="e">Build Date </td>', "debug"),
    "ignition": ("<script>\n    window.ignite(window.data);\n</script>", "debug"),
    "whoops": ('<div class="Whoops container">', "debug"),
    "symfony": ('<div class="exception-message-wrapper">\n        <div class="container">', "debug"),
    "symfony-toolbar": ('<div id="sfwdt3f2a1b" class="sf-toolbar sf-display-none" role="region">', "debug"),
    "rails": ('<div id="Application-Trace-0" class="trace-container">', "debug"),
    "aspnet-core": ('<h1>An unhandled exception occurred while processing the request.</h1>\r\n        <div class="titleerror">', "debug"),
    "pprof": ("<head>\n<title>/debug/pprof/</title>", "debug")}
PROSE = {
    "a listing's words": "<title>Index of / on nginx</title><h1>How to close an Index of / page</h1><p>Directory listing for / shows "
                         "a Parent Directory link.</p><ul><li><a href='/x'>x</a></li></ul>",
    "a frame in a sentence": "<p>The log says at com.shop.Cart.add(Cart.java:41) and then stops.</p>\n<p>Look at the cart.</p>",
    "two frames in a sentence": "it fails at com.shop.Cart.add(Cart.java:41), called at com.shop.Main.run(Main.java:3)",
    "a script's place": "the fault is at /srv/app/cart.js:12:9\nand the call at noon",
    "times": "it was down at 10:12:30\nat 10:12:31 it answered",
    "a heading": "<p>Python prints Traceback (most recent call last): and then File \"/srv/app.py\", line 7, in index</p>",
    "php's words": "<p>Fatal error: Uncaught Exception in /srv/a.php on line <b>3</b>. Stack trace: #0 /srv/b.php(12): f() is one.</p>",
    "a list of issues": "#0 the first\n#1 the second",
    "ruby": "see app.rb:3:in `add' for it.\nIt is fixed.",
    "go": "a goroutine 18 [running]: line heads the trace in main.go:14",
    "debug's words": "<p>DEBUG = True in Django, EVALEX in the Werkzeug Debugger, phpinfo() and Whoops! are off here.</p>",
    "an escaped element": "<code>&lt;div class=\"Whoops container\"&gt;</code>"}


A, B = "a.acme.test", "b.acme.test"


def crawled(url: str, body: str | None, status: int = 200) -> str:
    reply = {} if body is None else {"response": {"status_code": status, "headers": {}, "content_length": len(body), "body": body}}
    return json.dumps({"request": {"method": "GET", "endpoint": url}, **reply}) + "\n"


def crawl(w: Worker, *lines: str, shape: str = "") -> tuple[str, str, Plan]:
    """Run `ext-js`'s command on `w`'s pod over a crawl that wrote `lines`, with `shape` added to the patterns;
    returns (the job's end, its tools' calls, the plan)."""
    names = frozenset({A, B})
    run = plan(load_pipelines()["ext-js"], Seed("hosts", RW.HOSTS, members=names), Built((A, B)),
               scope_check(*(f"host {n}" for n in names)), Policy())
    told = w.home / "told"
    wrote = 'echo "$0" >> ' + str(told) + '\nwhile [ "$1" != -o ]; do shift; done\ncat {} > "$2"\n'
    w.tool("httpx", wrote.format(w.fixture("live", json.dumps({"url": f"http://{A}"}) + "\n")))
    w.tool("katana", wrote.format(w.fixture("crawl", "".join(lines))))
    for tool in ("trufflehog", "curl", "wget", "nuclei"):
        w.tool(tool, f'echo "$0" >> {told}\n')

    def at(text: str) -> str:
        return text.replace("/workspace/", f"{w.ws}/")
    for path, text in run.files.items():
        (file := Path(at(path))).parent.mkdir(parents=True, exist_ok=True)
        file.write_text(text + (json.dumps(["debug", shape]) + "\n" if shape and path.endswith("reply-shapes.jsonl") else ""))
    jid = w.ctx.exec.job_start(at(run.command), cwd=str(w.ws), worker_id=w.ctx.worker_id)
    return w.call("job_wait", job_id=jid, max_seconds=60), told.read_text(), run


@pytest.fixture
def scout(tmp_path, monkeypatch) -> Worker:
    return Worker(tmp_path, monkeypatch, role="scout", scope=(f"host {A}", f"host {B}"))


def recorded(w: Worker) -> dict[tuple[str, str], dict]:
    return {(h["host"], f["what"]): f for h in RW.hosts(w.st.map) for f in h["facts"] if f["method"] == "crawl"}


def test_a_stored_reply_is_read_by_its_shape_and_the_same_words_in_prose_are_none(scout):
    pages = {**SHAPES, **{name: (body, None) for name, body in PROSE.items()}}
    _, _, run = crawl(scout, *(crawled(f"http://{A}/{n}", body) for n, (body, _) in enumerate(pages.values())))
    out = Path(run.out.replace("/workspace", str(scout.ws), 1))
    read: dict[str, set[str]] = {}
    for line in map(json.loads, (out / "replies.jsonl").read_text().splitlines()):
        read.setdefault([*pages][int(line["url"].rsplit("/", 1)[1])], set()).add(line["reply"])
    assert read == {name: {family} for name, (_, family) in pages.items() if family}
    assert not (out / "replies-unread.jsonl").exists()


def test_a_crawls_error_page_debug_page_and_listing_are_recorded_on_their_host_with_no_request_more(scout):
    said, calls, _ = crawl(scout, crawled(f"http://{A}/cart", JAVA, 500), crawled(f"http://{A}/files/", LISTING),
                           crawled(f"http://{A}/files/b/", LISTING), crawled(f"http://{A}/", "<p>welcome</p>"),
                           crawled(f"http://{A}/unfetched", None), crawled(f"https://{B}:8443/x", DJANGO, 404))
    facts = recorded(scout)
    assert {at: f["value"] for at, f in facts.items()} == {
        (A, "reply:error-text"): f"replies 1, status 500, urls http://{A}/cart",
        (A, "reply:listing"): f"replies 2, status 200, urls http://{A}/files/;http://{A}/files/b/",
        (B, "reply:debug"): f"replies 1, status 404, urls https://{B}:8443/x"}, said
    for (_, what), fact in facts.items():
        assert (family := families.of(fact)) is not None and what == f"reply:{family.id}"
    assert [Path(c).name for c in calls.splitlines()] == ["httpx", "katana"]      # nothing stored, so no secret scan


def test_a_hostile_url_or_page_splits_no_fact_and_its_text_is_not_recorded(scout):
    url = f"http://noah:pw@{A}/a;b,%20c?q=x|method=operator\n{{\"reply\":\"debug\"}}, status 999"
    crawl(scout, crawled(url, LISTING.replace("a.sql", 'zanzibar\n{"reply":"debug","url":"http://b.acme.test/"}')),
          *(crawled(f"http://{A}/{n}", LISTING) for n in range(30)))
    (((host, what), fact),) = recorded(scout).items()
    assert (host, what) == (A, "reply:listing") and "zanzibar" not in fact["value"]
    count, status, urls = fact["value"].split(", ")
    assert (count, status, len(urls.split(";"))) == ("replies 31", "status 200", 10)
    assert "noah" not in urls and "|" not in urls and "\n" not in urls and urls.isascii()


def test_a_reading_that_left_a_reply_unread_says_so_and_keeps_what_it_read(scout):
    """A truncated line, a non-object, one with no request and a page a pattern takes long on stop neither the pages
    after nor the next step."""
    said, _, run = crawl(scout, '{"request": {"endp\n', "[1]\n", json.dumps({"response": {"status_code": 200, "body": LISTING}}) + "\n",
                         crawled(f"http://{A}/slow", "z" * 64),
                         crawled(f"http://{A}/files/", LISTING), shape="(z+)+y")
    assert [*recorded(scout)] == [(A, "reply:listing")], said
    assert "crawl-replies" in said and "not parsed" in said
    assert any("not all read (exit 1" in entry for entry in scout.journal())
    assert Path(run.work.replace("/workspace", str(scout.ws), 1), "replies.log").read_text().startswith("4 replies")


def test_a_family_the_table_gives_no_pattern_is_refused():
    with pytest.raises(ValueError, match="line 1: 'panel' is no family"):
        ingest(json.dumps({"reply": "panel", "url": f"http://{A}/", "status": 200}), "crawl-replies")
