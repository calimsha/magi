"""The endpoints a document, the source code or a served description names (`engagement/endpoints.py`), from where they
stand to the known tables the ledger holds: a run started on an engagement's directory, a repository that closes, and a
listing whose run kept an API description."""
from __future__ import annotations

import asyncio
import hashlib
import json
import os
import shutil
import time
from collections.abc import Mapping
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl

import pytest
from fixtures.autoingest import Worker
from fixtures.coordinator import capture_log, coordinator, idle_runtime
from fixtures.engyaml import new_engagement, scoped
from fixtures.ledger_seed import on_a_line
from fixtures.pipelines import pipeline_file, scope_of
from fixtures.runtime import fake_hub  # noqa: F401  (autouse: an in-memory hub serves the tools)
from fixtures.scope import scope_check
from fixtures.scope_order import LIVE_HOST, REPO, finish, live_after, ordered

from magi.coordinator import driver as DV
from magi.coordinator import endpoints as CE
from magi.engagement import artifacts as AF
from magi.engagement import endpoints as EP
from magi.exec import pipelines as PX
from magi.exec.pipelines import Policy, load_pipelines, plan, resolve_seed, run_input
from magi.mcp import artifacts as MA
from magi.mcp.recording import ran
from magi.state import DB_NAME, EventStore, Refused
from magi.state import artifacts as SA
from magi.state.not_tested import not_tested
from magi.state.views import spawn as SP

HOST = "app.acme.test"
AWS = "AKIA" + "QWERTYUIOPASDFGH"          # the shape of an AWS access key id, which the detector knows
OPENAPI: dict[str, Any] = {
    "openapi": "3.0.3",
    "servers": [{"url": "https://{env}.acme.test/api/v1", "variables": {"env": {"default": "app"}}}],
    "components": {"parameters": {"page": {"name": "page", "in": "query", "schema": {"type": "integer", "default": 3}}},
                   "schemas": {"Order": {"properties": {
                       "qty": {"type": "integer"}, "name": {"type": "string", "example": "x"}, "tags": {"type": "array"},
                       "gift": {"type": ["null", "boolean"]}}}}},
    "paths": {
        "/orders/{id}": {
            "parameters": [{"name": "id", "in": "path", "example": 7}],
            "get": {"parameters": [{"$ref": "#/components/parameters/page"}, {"name": "X-Key", "in": "header", "example": "kk"}]},
            "put": {"requestBody": {"content": {"application/json": {"schema": {"$ref": "#/components/schemas/Order"}}}}}},
        "/search": {"post": {"requestBody": {"content": {"application/x-www-form-urlencoded": {
            "schema": {"properties": {"a b": {"enum": ["1&2", "3"]}}}}}}}}}}
SWAGGER: dict[str, Any] = {
    "swagger": "2.0", "host": "app.acme.test:8443", "schemes": ["https"], "basePath": "/v2",
    "paths": {"/users/{id}": {"post": {"parameters": [
        {"name": "id", "in": "path", "type": "integer"},
        {"name": "user", "in": "body", "schema": {"properties": {"age": {"type": "number"}}}}]}}}}
POSTMAN: dict[str, Any] = {
    "info": {"schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"},
    "variable": [{"key": "site", "value": "http://app.acme.test:8080/shop"}],
    "item": [{"name": "a folder", "item": [
        {"request": {"method": "GET", "url": {"host": ["{{site}}"], "path": ["carts", ":cart"], "variable": [
            {"key": "cart", "value": "9"}], "query": [{"key": "full", "value": "yes"}, {"key": "off", "disabled": True}]}}},
        {"request": {"method": "POST", "url": "{{baseUrl}}/login?next=home", "body": {
            "mode": "raw", "raw": '{"user": "bob", "age": {{age}}}'}}}]}]}
BRIEF = """# acme

## Endpoints
GET /orders?sort=date
- `POST /orders {"item":"a","n":2}`
- DELETE https://app.acme.test/orders/{id=42}
"""


def written(d: Path, files: Mapping[str, str | bytes]) -> Path:
    """The engagement directory `d` with `files`, by their path under it."""
    for name, text in files.items():
        (d / name).parent.mkdir(parents=True, exist_ok=True)
        (d / name).write_bytes(text.encode() if isinstance(text, str) else text)
    return d


def started(d: Path) -> tuple[EventStore, list[str]]:
    """The ledger and the log of a run started on `d` and gone through its first pass."""
    c = coordinator(d, idle_runtime())
    log = capture_log(c)
    asyncio.run(c.run(once=True))
    return EventStore(d), log


def acme(tmp_path: Path, *hosts: str, type_: str = "lab") -> Path:
    return scoped(tmp_path, [("host", h) for h in hosts or (HOST,)], type_=type_, mode="supervised")


def tables(s: EventStore, host: str = HOST) -> dict[tuple[str, str], list[dict[str, str]]]:
    """The known tables of `host`, by what each was read from and its port."""
    out = {}
    for k in SA.known(s.state, host):
        held = AF.open_artifact(s.dir, k.row["hash"], "table")
        assert held is not None
        out[k.what, k.port] = [line for _, line in held.rows()]
    return out


def asked(line: Mapping[str, str]) -> str:
    """The request of a line, its body after it."""
    query = f"?{line['query']}" if line["query"] else ""
    return f"{line['method']} {line['origin']}{line['path']}{query}" + (f" {line['data']}" if line["data"] else "")


def requested(d: Path) -> set[str]:
    """The addresses the probe of `HOST`'s port 443 is given of what the ledger of `d` holds."""
    c = coordinator(d, idle_runtime())
    scope, p = scope_of(DV.context(c, None)), load_pipelines()["app-react"]
    seed = resolve_seed(scope, HOST)
    return set(run_input(c.store, scope, p, seed, HOST, "443/tcp").items)


def read_one(name: str, text: str, placed: str | None = None, only: str | None = None) -> EP.Read:
    return EP.read(EP.Document(name, placed, text), only)


# ------------------------------------------------------------------------------------------------- the documents

def test_a_run_started_on_a_directory_of_documents_records_the_endpoints_each_names_by_host_and_port(tmp_path):
    """One table per document and port, each line with its method, path under the server's, parameters, the document's
    values and where it was read. A path tied to no server is of any port."""
    d = written(acme(tmp_path), {"brief.md": BRIEF, "endpoints/orders.yaml": json.dumps(OPENAPI),
                                 f"endpoints/{HOST}/users.json": json.dumps(SWAGGER, indent=2),
                                 f"endpoints/{HOST}/shop.postman.json": json.dumps(POSTMAN)})
    s, log = started(d)
    got = tables(s)
    at = f"endpoints/{HOST}/"
    assert {place: [asked(line) for line in lines] for place, lines in got.items()} == {
        ("brief.md", "any"): ["GET /orders?sort=date", 'POST /orders {"item":"a","n":2}'],
        ("brief.md", "443"): [f"DELETE https://{HOST}/orders/{{id=42}}"],
        ("endpoints/orders.yaml", "443"): [
            f"GET https://{HOST}/api/v1/orders/{{id=7}}?page=3", f"POST https://{HOST}/api/v1/search a%20b=1%262",
            f'PUT https://{HOST}/api/v1/orders/{{id=7}} {{"qty":1,"name":"x","tags":[],"gift":true}}'],
        (f"{at}users.json", "8443"): [f'POST https://{HOST}:8443/v2/users/{{id=1}} {{"age":1}}'],
        (f"{at}shop.postman.json", "8080"): [f"GET http://{HOST}:8080/shop/carts/{{cart=9}}?full=yes"],
        (f"{at}shop.postman.json", "any"): ['POST /login?next=home {"user":"bob","age":1}']}
    lines = [line for table in got.values() for line in table]
    assert {line["state"] for line in lines} == {"known"} and {line["seen"] for line in lines} == {"document"}
    assert {(line["path"], line["params"], line["from"]) for line in got["brief.md", "any"]} == {
        ("/orders", "sort", "brief.md:4"), ("/orders", "item,n", "brief.md:5")}
    assert next(line for line in lines if line["method"] == "PUT")["params"] == "gift,id,name,qty,tags"
    [event] = [e for e in s.log.events(kinds=("artifact.recorded",)) if e["name"].endswith("orders.yaml")]
    assert (event["actor"], event["covers"], event["counts"]) == ("coordinator", [HOST], {"known": 3})
    assert not event.get("scope_item") and any(f"known endpoints of {HOST} port 443, from endpoints/orders.yaml: 3 line(s)" in x for x in log)
    brief = SP.spawn_brief(s.state, s.map, HOST, "handler")
    assert f"known endpoints, {at}users.json, port 8443: 1 line(s); known 1 (artifact " in brief
    assert "known endpoints, brief.md: 2 line(s); known 2" in brief


def test_an_upload_a_document_names_reads_so_in_the_probes_table_whatever_else_names_it(tmp_path):
    """A multipart body, a Swagger file field and a Postman file are uploads, unless the operation takes JSON too. The
    probe's table keeps `upload` where the brief names the same request."""
    multipart = {"multipart/form-data": {"schema": {"properties": {"pic": {"format": "binary"}, "caption": {}}}}}
    spec = {"openapi": "3.0.0", "servers": [{"url": f"https://{HOST}"}], "paths": {
        "/avatar": {"post": {"requestBody": {"content": multipart}}},
        "/note": {"post": {"requestBody": {"content": {**multipart, "application/json": {"schema": {"properties": {"text": {}}}}}}}}}}
    swagger = {"swagger": "2.0", "paths": {"/scan": {"put": {"parameters": [
        {"name": "doc", "in": "formData", "type": "file"}, {"name": "kind", "in": "formData"}]}}}}
    body = {"mode": "formdata", "formdata": [{"key": "f", "type": "file"}, {"key": "to", "value": "x"}]}
    postman = {**POSTMAN, "item": [{"request": {"method": "POST", "url": f"https://{HOST}/import", "body": body}}]}
    d = written(acme(tmp_path), {"brief.md": f"## Endpoints\nPOST https://{HOST}/avatar caption=a&pic=b\n", **{
        f"endpoints/{HOST}/{n}.json": json.dumps(doc) for n, doc in (("a", spec), ("b", swagger), ("c", postman))}})
    s, _ = started(d)
    p, scope = load_pipelines()["app-react"], scope_check(f"host {HOST}")
    built = run_input(s, scope, p, resolve_seed(scope, HOST), HOST, "443/tcp")
    lines = {line["path"]: (line["state"], line["params"]) for line in built.rows}
    assert lines == {"/avatar": ("upload", "caption,pic"), "/note": ("known", "text"), "/import": ("upload", "f,to")}
    assert {(line["path"], line["state"]) for table in tables(s).values() for line in table} == {
        ("/avatar", "upload"), ("/avatar", "known"), ("/note", "known"), ("/scan", "upload"), ("/import", "upload")}


def known_to(d: Path) -> tuple[dict[str, int], int, int, int]:
    """What a run started on `d` knows of the documented endpoints: the position each probed path is known since, the
    brief's tables, the count under "Not tested" and the records the start added."""
    head = 0
    if (d / DB_NAME).exists():
        with EventStore(d) as before:
            head = before.state["last_seq"]
    s, _ = started(d)
    with s:
        p, scope = load_pipelines()["app-react"], scope_check(f"host {HOST}")
        sent = {line["path"] for line in run_input(s, scope, p, resolve_seed(scope, HOST), HOST, "443/tcp").rows}
        since = {line["path"]: k.since for k in SA.known(s.state, HOST) for line in tables(s)[k.what, k.port]}
        assert sent == since.keys() and s.verify()
        gaps = not_tested(s, s.state, s.map).hosts[0].parts.get("runs", ())
        return (since, SP.spawn_brief(s.state, s.map, HOST, "handler").count("known endpoints, "),
                sum(int(g.said.split()[0]) for g in gaps if "a document names" in g.said),
                len(s.log.events(head, ("artifact.recorded", "endpoints.read"))))


def test_what_is_known_is_what_the_last_start_read_of_the_documents(tmp_path):
    """A file taken out or put back counts from the next start, so a wrong route the operator removes is not probed
    again; an unchanged one is known since it was first read so."""
    x, y, kept = (f"GET https://{HOST}/{name}\n" for name in ("x", "y", "kept"))
    file, other = f"endpoints/{HOST}/a.txt", f"endpoints/{HOST}/b.txt"
    d = written(acme(tmp_path), {file: x, other: kept})
    first, *shown, _ = known_to(d)
    assert first.keys() == {"/x", "/kept"} and shown == [2, 2]
    assert known_to(d) == (first, 2, 2, 0)                                   # read again, and no news
    shutil.rmtree(AF.directory(d))                                           # purged, and the engagement restored
    assert known_to(d) == (first, 2, 2, 0)
    written(d, {file: y})
    second, *shown, _ = known_to(d)
    assert second.keys() == {"/y", "/kept"} and shown == [2, 2]
    assert second["/kept"] == first["/kept"] and second["/y"] > first["/x"]
    written(d, {file: x})
    third, *shown, _ = known_to(d)
    assert third.keys() == {"/x", "/kept"} and shown == [2, 2] and third["/x"] > second["/y"]
    (d / file).unlink()
    assert known_to(d) == ({"/kept": first["/kept"]}, 1, 1, 1)
    (d / other).unlink()
    assert known_to(d) == ({}, 0, 0, 1) and known_to(d) == ({}, 0, 0, 0)


def test_only_the_lines_under_the_briefs_heading_endpoints_are_requested(tmp_path):
    """A route or a URL in the rules of engagement, in the notes, in a comment or under any other heading is asked of
    nobody, on a line of its own or in a sentence. A brief with no such heading names nothing."""
    elsewhere = (f"## Rules of engagement (prose)\nNever touch https://{HOST}/admin/wipe or GET /rules.\n"
                 f"GET https://{HOST}/forbidden\n<!--\n## Endpoints\nGET https://{HOST}/commented\n-->\n")
    notes = f"## Notes\nGET /notes\nhttps://{HOST}/noted\n"
    d = written(acme(tmp_path / "with"), {
        "brief.md": f"{elsewhere}\n### ENDPOINTS\nGET https://{HOST}/asked\n<!-- not now:\nGET https://{HOST}/later\n-->\n\n{notes}"})
    s, log = started(d)
    assert requested(d) == {f"https://{HOST}/asked"}
    assert [(x["path"], x["from"]) for lines in tables(s).values() for x in lines] == [("/asked", "brief.md:10")]
    assert not any(EP.NO_ROUTE in x for x in log)
    d = written(acme(tmp_path / "without"), {"brief.md": elsewhere + notes})
    s, _ = started(d)
    assert (requested(d), tables(s)) == (set(), {})


def test_a_line_of_the_section_is_requested_where_the_whole_of_it_is_a_route_and_else_counted(tmp_path):
    at = f"https://{HOST}"
    d = written(acme(tmp_path), {"brief.md": f"""## Endpoints
- GET {at}/item
* `GET {at}/quoted`
1. {at}/numbered
{at}/bare

GET {at}/orders/1 but never as an administrator
Leave {at}/admin alone.
GET {at}/refund <!-- only with the client's word -->
"""})
    s, log = started(d)
    assert requested(d) == {f"{at}/item", f"{at}/quoted", f"{at}/numbered", f"{at}/bare"}
    text = "endpoints brief.md names that no table holds: 3 reads as no route"
    assert [e["text"] for e in s.log.events(kinds=("journal",)) if EP.NO_ROUTE in e["text"]] == [text]
    assert any(text in x for x in log)


def test_a_text_file_under_endpoints_is_read_whole_by_the_same_grammar(tmp_path):
    """Every line counts under any heading; a file that holds no route is left out, its lines counted."""
    at = f"endpoints/{HOST}"
    d = written(acme(tmp_path), {f"{at}/a.md": f"# Shop\n- GET https://{HOST}/a\n## Notes\nhttps://{HOST}/b\nsee https://{HOST}/c\n",
                                 f"{at}/b.txt": f"Leave https://{HOST}/d alone.\n"})
    s, log = started(d)
    assert requested(d) == {f"https://{HOST}/a", f"https://{HOST}/b"}
    assert [x["state"] for x in tables(s)[f"{at}/b.txt", "any"]] == ["left out: unreadable"]
    for name in ("a.md", "b.txt"):
        assert any(f"endpoints {at}/{name} names that no table holds: 1 reads as no route" in x for x in log)


def test_a_file_whose_name_holds_a_line_break_is_named_on_one_line_wherever_it_is_named(tmp_path):
    d = written(acme(tmp_path), {f"endpoints/{HOST}/a\n\x1b[2J\tb.txt": "GET /a\n", "endpoints/c\nd.txt": "GET https://evil.example/\n"})
    s, log = started(d)
    [(what, _)] = tables(s)
    assert what == f"endpoints/{HOST}/a%0A%1B[2J%09b.txt" and [x["from"] for x in tables(s)[what, "any"]] == [f"{what}:1"]
    said = [*log, *(e["text"] for e in s.log.events(kinds=("journal",))), SP.spawn_brief(s.state, s.map, HOST, "handler")]
    assert sum("c%0Ad.txt" in x for x in said) >= 2 and not any("\x1b" in x or "c\nd" in x or "a\n%" in x for x in said)


def test_a_line_is_of_the_host_of_its_directory_then_its_server_then_the_scopes_one_host_and_what_has_none_is_said(tmp_path):
    """With two hosts in scope a bare route of the brief is tied to none, and a host the scope does not hold has no
    table. What no table takes is one journal entry a document."""
    d = written(acme(tmp_path, HOST, "10.0.0.5"), {
        "brief.md": "## Endpoints\nGET /bare\nGET https://evil.example/x\nGET http://10.0.0.5/y\n",
        "endpoints/10.0.0.5/api.json": json.dumps(SWAGGER), "endpoints/notes.bin": b"\xff\xfe\x00",
        "endpoints/evil.example/routes.txt": "GET /z\n", "endpoints/.hidden": "GET /hidden\n"})
    s, log = started(d)
    assert tables(s) == {}
    assert {place: [asked(x) for x in lines] for place, lines in tables(s, "10.0.0.5").items()} == {
        ("brief.md", "80"): ["GET http://10.0.0.5/y"],
        ("endpoints/10.0.0.5/api.json", "8443"): ['POST https://10.0.0.5:8443/v2/users/{id=1} {"age":1}']}
    said, outside = [e["text"] for e in s.log.events(kinds=("journal",)) if e["text"].startswith("endpoints ")], "a host the scope does not hold"
    assert said == [
        f"endpoints brief.md names that no table holds: 1 tied to no host; those of evil.example port 443: {outside}",
        f"endpoints endpoints/evil.example/routes.txt names that no table holds: those of evil.example: {outside}",
        "endpoints endpoints/notes.bin names that no table holds: 1 left out: unreadable"]
    assert all(any(text in x for x in log) for text in said)


@pytest.mark.parametrize("type_", ["client", "lab"], ids=["gated", "not-gated"])
@pytest.mark.security
def test_c1_no_secret_a_document_shows_reaches_a_known_table_or_its_record(tmp_path, type_):
    """C1, C2: headers, auth blocks and scripts are not read, a secret-named or detected value is replaced, and a line
    still flagged keeps no path, query, body or name; with the secret gate and without."""
    collection = {**POSTMAN, "auth": {"type": "bearer", "bearer": [{"key": "token", "value": "hunter2-auth"}]},
                  "event": [{"listen": "prerequest", "script": {"exec": ["hunter2-script"]}}],
                  "variable": [{"key": "api_key", "value": "hunter2-variable"}], "item": [{"request": {
                      "method": "POST", "header": [{"key": "Authorization", "value": "Bearer hunter2-header"}],
                      "auth": {"basic": [{"key": "password", "value": "hunter2-basic"}]},
                      "url": {"raw": "", "host": ["{{b}}"], "path": ["p"], "query": [{"key": "k", "value": "{{api_key}}"}]},
                      "body": {"mode": "raw", "raw": '{"who":{"password":"hunter2-nested"},"n":1,"note":"' + AWS + '"}'}}}]}
    schema = {"properties": {"password": {"example": "hunter2-field"}, "key": {"example": AWS}}}
    described = {"openapi": "3.0.0", "components": {"securitySchemes": {"k": {"x-example": "hunter2-scheme"}}}, "paths": {
        "/pay": {"post": {"parameters": [{"name": "apiKey", "in": "query", "example": "hunter2-query"},
                                         {"name": "X-Api-Key", "in": "header", "example": "hunter2-parameter"},
                                         {"name": "sid", "in": "cookie", "example": "hunter2-cookie"}],
                          "requestBody": {"content": {"application/json": {"schema": schema}}}}},
        f"/keys/{AWS}": {"get": {}}}}
    d = written(acme(tmp_path, type_=type_), {
        "brief.md": f"## Endpoints\nPOST /in user=bob&password=hunter2-form\nGET https://bob:hunter2-userinfo@{HOST}/x?token=hunter2-url\n",
        f"endpoints/{HOST}/c.json": json.dumps(collection), f"endpoints/{HOST}/d.json": json.dumps(described)})
    s, _ = started(d)
    got = tables(s)
    everything = json.dumps([list(got.items()).__repr__(), s.log.events(kinds=("artifact.recorded", "endpoints.read", "journal"))])
    assert "hunter2" not in everything and AWS not in everything
    assert [asked(x) for x in got["brief.md", "any"]] == ["POST /in user=bob&password=1"]
    assert [asked(x) for x in got["brief.md", "443"]] == [f"GET https://{HOST}/x?token=1"]
    assert [asked(x) for x in got[f"endpoints/{HOST}/c.json", "any"]] == [
        'POST /p?k=1 {"who":{"password":"1"},"n":1,"note":"1"}']
    [flagged, pay] = got[f"endpoints/{HOST}/d.json", "any"]
    assert asked(pay) == 'POST /pay?apiKey=1 {"password":"1","key":"1"}'
    assert (flagged["state"], flagged["path"] + flagged["query"] + flagged["params"] + flagged["data"]) == (
        "left out: reads as a secret", "")
    routes = EP.routes("git/app", [{"path": "app", "entrypoints": [{"name": "GET /download?token=hunter2", "ref": "a.py:3"}]}], [HOST])
    assert [(x.path, x.query) for x in routes.lines] == [("/download", "token=1")]


def test_a_description_past_the_bound_is_read_whole_and_each_line_left_out_is_counted(tmp_path):
    doc = {"openapi": "3.0.0", "paths": {f"/thing{n}/{{id}}": {"get": {"summary": "Read a thing"}} for n in range(2500)}}
    d = written(acme(tmp_path), {f"endpoints/{HOST}/big.json": json.dumps(doc, indent=2)})
    s, _ = started(d)
    [k] = SA.known(s.state, HOST)
    assert k.row["count"] == 2500 and k.row["counts"] == {"known": 2000, "left out: over the bound": 500}
    [lines] = tables(s).values()
    assert sum(line["path"].startswith("/thing") for line in lines) == 2500
    assert on_a_line(SP.spawn_brief(s.state, s.map, HOST, "handler"), "2500", *(f"{name} {n}" for name, n in k.row["counts"].items()))


def test_a_file_that_is_not_read_is_a_line_of_its_hosts_table(tmp_path, monkeypatch):
    """One over the cap, one past the last read, one that is no text, a link, a pipe and one that names nothing: each
    says why in the table of the host its directory is named after, and none is followed or waited for."""
    monkeypatch.setattr(EP, "BYTES", 40)
    monkeypatch.setattr(EP, "FILES", 7)
    d = written(tmp_path / "e", {"brief.md": "## Endpoints\nGET /a\n", "secret.txt": "GET /linked\n", **{f"endpoints/{HOST}/{name}": text for name, text in {
        "1.txt": "GET /b\n", "2.txt": "GET /long " + "x" * 40, "3.txt": b"\xff\xfeGET /c", "6.txt": "nothing here\n",
        "8.txt": "GET /late\n"}.items()}})
    (d / "endpoints" / HOST / "4.txt").symlink_to(d / "secret.txt")
    os.mkfifo(d / "endpoints" / HOST / "5.txt")
    got = {doc.name.rpartition("/")[2]: [(x.path, x.state) for x in EP.read(doc).lines] for doc in EP.documents(d)}
    unread, brief = [("", "left out: unreadable")], got.pop("brief.md")
    assert brief == [] and got == {"1.txt": [("/b", "known")], "2.txt": [("", "left out: file too large")], "3.txt": unread,
                                   "4.txt": unread, "5.txt": unread, "6.txt": unread, "8.txt": [("", "left out: too many files")]}


@pytest.mark.parametrize("line, request_", [
    ("- `GET /a/{id}/b/<int:n>/:slug.json`", "GET /a/{id=1}/b/{n=1}/{slug=1}.json"),
    ("12. GET /a?q=<x>&r={y}&s=\r", "GET /a?q=1&r=1&s=1"),
    ("  * POST /a  b=1&c=", "POST /a b=1&c=1"),
    ("`PUT /c {\"x\": [1, {\"y\": null}]}`", 'PUT /c {"x":[1,{"y":null}]}'),
    ("https://app.acme.test:443/Orders(1)#d", f"GET https://{HOST}/Orders(1)"),
    ("GET //evil.example/x", "GET /evil.example/x"),
    ("GET /\x1b2Jé", "GET /%1B2J%C3%A9")])
def test_a_line_that_is_nothing_but_a_route_is_its_request(line, request_):
    got = read_one("notes.txt", line, only=HOST)
    assert ([asked(x._asdict()) for x in got.lines], got.unplaced) == ([request_], {})


@pytest.mark.parametrize("line, counted", [
    *((line, {EP.NO_ROUTE: 1}) for line in (
        "GET /a then GET /b", "The order page is GET /a", "`GET /a` and `GET /b`", "| `GET /a` |", "[docs](https://app.acme.test/a)",
        "POST /a b=1 to end", 'POST /a {"x":', "HEAD /a", "get /a", "x/GET /a", "GET /a<!-- not this one -->", "<!-- old --> GET /a")),
    *((line, {}) for line in ("", " \t\r", "# GET /a", "<!-- GET /a -->", "<!--\nGET /a", "```"))])
def test_any_other_line_is_no_request_and_counted_unless_it_is_blank_a_comment_or_a_heading(line, counted):
    got = read_one("notes.txt", line, only=HOST)
    assert ([x for x in got.lines if x.state == "known"], got.unplaced) == ([], counted)


def test_a_document_whose_reading_fails_is_left_out_and_the_run_starts_all_the_same(tmp_path):
    """Whatever the parser or the reader raises for one document leaves that document out, whole: the run starts, and
    the documents beside it are read."""
    at = f"endpoints/{HOST}/"
    reference = '{"openapi":"3","x":[],"paths":{"/a":{"get":{}},"/b":{"$ref":"#/x/' + "9" * 4301 + '"}}}'
    d = written(acme(tmp_path), {
        f"{at}digits.json": reference, f"{at}tag.yaml": "openapi: 3\nx: !!bool maybe\npaths: {/a: {get: {}}}\n",
        f"{at}cut.json": json.dumps(OPENAPI)[:-9], f"{at}deep.json": "[" * 200_000, f"{at}good.txt": "GET /a\n"})
    s, log = started(d)
    left = [("", "left out: unreadable")]
    assert {what: [(x["path"], x["state"]) for x in lines] for (what, _), lines in tables(s).items()} == {
        **{f"{at}{name}": left for name in ("digits.json", "tag.yaml", "cut.json", "deep.json")},
        f"{at}good.txt": [("/a", "known")]}
    assert any("tag.yaml: 1 line(s); left out: unreadable 1" in x for x in log)


HAR = json.dumps({"log": {"entries": [{"request": {"method": "POST", "url": f"https://{HOST}/pay"}, "response": {
    "content": {"text": "see https://cdn.example/lib.js and GET /admin"}, "redirectURL": "https://sso.example/in"}}]}}, indent=1)


@pytest.mark.parametrize("name, text", [
    ("session.har", HAR), ("session.json", HAR), ("session.har", HAR[:-9]), ("list.json", '["https://cdn.example/a"]'),
    ("conf.yaml", "servers:\n- https://cdn.example/a\n"), ("crawl.txt", '{"url":"https://cdn.example/a"}\n{"url":"https://cdn.example/b"}\n'),
    ("burp.xml", '<?xml version="1.0"?>\n<items><item><url><![CDATA[https://cdn.example/a]]></url></item></items>\n'),
    ("page.txt", "<!DOCTYPE html>\n<a href='https://cdn.example/a'>\n")],
    ids=["har", "har-as-json", "cut-har", "json-list", "yaml", "json-lines", "xml", "html"])
def test_a_structured_document_of_no_format_the_reader_knows_is_left_out_and_never_read_as_text(name, text):
    """The addresses such a file holds are other hosts' too: read as text, each would be asked of the directory's
    host."""
    [line] = read_one(f"endpoints/{HOST}/{name}", text, placed=HOST).lines
    assert (line.host, line.path, line.state) == (HOST, "", EP.UNREADABLE)


def test_a_text_file_is_read_as_text_whatever_mark_it_opens_with():
    for name, text in (("a.txt", "- GET /a\n- GET /b\n"), ("a.md", "[docs](https://app.acme.test/c) and\nGET /a\nGET /b\n"),
                       ("a.txt", "<https://app.acme.test/c>\nGET /a\nGET /b"), ("a.yaml", "GET /a\nGET /b\n"), ("a.txt", "Shop: these\nGET /a\nGET /b\n")):
        assert [x.path for x in read_one(name, text, placed=HOST).lines] == ["/a", "/b"], text


def test_a_request_that_cannot_be_made_is_left_out_and_shows_no_more_of_itself_than_its_path():
    got = read_one("notes.txt", "GET /a/{b}c}\nGET /{open?password=hunter2\nGET http://app.acme.test:99999/x\n", only=HOST).lines
    assert [(x.host, x.path, x.query, x.state) for x in got] == [
        (HOST, "/a/{b}c}", "", EP.UNREADABLE), (HOST, "/{open", "", EP.UNREADABLE), (HOST, "/x", "", EP.UNREADABLE)]


# ------------------------------------------------------------------------------------------- a served description

SITE = f"https://{HOST}:8443"


def typed(*wraps: str, name: str = "String", kind: str = "SCALAR") -> dict[str, Any]:
    """The type `name` of a GraphQL schema, inside each of `wraps`, the outermost first."""
    of: dict[str, Any] = {"kind": kind, "name": name, "ofType": None}
    for wrap in reversed(wraps):
        of = {"kind": wrap, "name": None, "ofType": of}
    return of


def schema_of(types: list[dict[str, Any]], **roots: str) -> str:
    return json.dumps({"data": {"__schema": {**{f"{kind}Type": {"name": name} for kind, name in roots.items()}, "types": types}}})


def test_a_graphql_schema_is_a_line_an_operation_with_the_smallest_document_that_asks_it():
    """Every argument is declared and named; one the operation must have has a value of its type. A query goes by the
    method that gave the schema, a mutation by POST. An operation whose name or type is no GraphQL is left out."""
    must, many = "NON_NULL", "LIST"
    types = [
        {"kind": "OBJECT", "name": "Q", "fields": [
            {"name": "me", "args": [], "type": typed(name="User", kind="OBJECT")},
            {"name": "find", "type": typed(must, many, name="Hit", kind="UNION"), "args": [
                {"name": "by", "type": typed(must, name="By", kind="INPUT_OBJECT")}, {"name": "ids", "type": typed(must, many, must, name="ID")},
                {"name": "first", "type": typed(name="Int"), "defaultValue": "10"}, {"name": "all", "type": typed(must, name="Boolean")}]},
            {"name": "a){b", "args": [], "type": typed()}, {"name": "cut", "args": [], "type": {"kind": must, "ofType": None}},
            {"name": "loop", "args": [{"name": "x", "type": typed(must, name="Loop", kind="INPUT_OBJECT")}], "type": typed()}]},
        {"kind": "OBJECT", "name": "M", "fields": [{"name": "pay", "args": [{"name": "n", "type": typed(must, name="Money")}], "type": typed()}]},
        {"kind": "INPUT_OBJECT", "name": "By", "inputFields": [{"name": "state", "type": typed(must, name="State", kind="ENUM")},
            {"name": "page", "type": typed(must, name="Int"), "defaultValue": "1"}, {"name": "note", "type": typed()}]},
        {"kind": "INPUT_OBJECT", "name": "Loop", "inputFields": [{"name": "x", "type": typed(must, name="Loop", kind="INPUT_OBJECT")}]},
        {"kind": "ENUM", "name": "State", "enumValues": [{"name": "OPEN"}, {"name": "SHUT"}]}]
    find = "query find($by: By!, $ids: [ID!]!, $first: Int, $all: Boolean!){find(by: $by, ids: $ids, first: $first, all: $all){__typename}}"
    pay = ("POST", "variables.n", {"query": "mutation pay($n: Money!){pay(n: $n)}", "variables": {"n": "1"}})
    asked = {"query": find, "variables": {"by": {"state": "OPEN"}, "ids": [], "all": True}}
    want = [("variables.all,variables.by,variables.first,variables.ids", asked), ("", {"query": "query me{me{__typename}}", "variables": {}})]
    for url, method in ((f"{SITE}/graphql?query=q", "GET"), (f"{SITE}/graphql", "POST")):
        lines = EP.described(url, schema_of(types, query="Q", mutation="M")).lines
        known = [line for line in lines if line.state == "known"]
        assert {(line.origin, line.path, line.seen, line.found) for line in known} == {(SITE, "/graphql", "described", f"{SITE}/graphql")}

        def held(line: EP.Line) -> dict[str, Any]:
            if line.data:
                return json.loads(line.data)
            given = dict(parse_qsl(line.query, strict_parsing=True))
            return {**given, "variables": json.loads(given["variables"])}
        got = [(line.method, line.params, held(line)) for line in known]
        assert sorted(got, key=str) == sorted([*((method, *x) for x in want), pay], key=str)
        assert [(line.state, line.path) for line in lines if line.state != "known"] == [
            ("left out: unreadable", f"/graphql#{name}") for name in ("a){b", "cut", "loop")]
        assert [EP.operation(line._asdict()) for line in known] == ["query me", "query find", "mutation pay"]


@pytest.mark.security
def test_s1_a_description_keeps_the_origin_it_was_served_from_and_a_reference_elsewhere_is_not_followed():
    doc = {**OPENAPI, "servers": [{"url": "https://evil.example/v9"}], "paths": {
        **OPENAPI["paths"], "/away": {"$ref": "https://evil.example/paths.json"}, "/file": {"$ref": "other.yaml#/x"}}}
    got = EP.described(f"{SITE}/docs/openapi.json?key=1", json.dumps(doc)).lines
    assert {x.host for x in got} == {HOST} and {x.origin for x in got} == {SITE}
    assert {x.found for x in got} == {f"{SITE}/docs/openapi.json"} and {x.seen for x in got} == {"described"}
    assert {x.path for x in got if x.state == EP.UNREADABLE} == {"/v9/away", "/v9/file"}
    relative = EP.described(f"{SITE}/docs/openapi.json", json.dumps({**OPENAPI, "servers": [{"url": "../v3"}]})).lines
    assert {x.path.split("/")[1] for x in relative} == {"v3"}


@pytest.mark.parametrize("text", [
    "<html>paths openapi</html>", "", "{}", '{"paths": 1, "openapi": 1}', "just text", '["paths", "openapi"]'])
def test_what_is_no_description_leaves_no_line(text):
    assert EP.described(f"{SITE}/openapi.json", text) == EP.Read((), {})


NEST = ("openapi: 3\nx0: &x0 [1,1,1,1,1,1,1,1,1,1]\n"
        + "".join(f"x{n}: &x{n} [{','.join([f'*x{n - 1}'] * 10)}]\n" for n in range(1, 9)) + "paths:\n  /a:\n    post:\n"
        "      requestBody: {content: {application/json: {example: {b: *x8}}}}\n")
FANNED = json.dumps({"openapi": "3", "x": {"get": {}, "post": {}, "parameters": [
    {"name": f"n{n}", "in": "query"} for n in range(5000)]}, "paths": {f"/{n}": {"$ref": "#/x"} for n in range(20000)}})


LONG_SERVER = json.dumps({"openapi": "3", "servers": [{"url": "/" + "a" * 200_000}], "paths": {f"/{n}": {} for n in range(5000)}})


@pytest.mark.parametrize("text", [NEST, FANNED, LONG_SERVER], ids=["nested-aliases", "one-item-everywhere", "long-prefix"])
def test_a_description_whose_references_multiply_ends_and_says_what_it_left(text):
    began = time.process_time()                  # its own work, whatever else the machine runs
    got = EP.described(f"{SITE}/openapi.yaml", text)
    assert time.process_time() - began < 20 and got.lines[-1].state == EP.OVER and len(got.lines) < 1000


# a list whose text is gigabytes long, in a few hundred bytes, for each `@` of a document
SHARED = "x0: &x0 [1,1,1,1,1,1,1,1,1,1]\n" + "".join(f"x{n}: &x{n} [{','.join([f'*x{n - 1}'] * 10)}]\n" for n in range(1, 10))
MEMBER = ("openapi: 3\npaths: {/a: {post: {requestBody: {content: {application/json: {schema: {properties: {b: {%s}}}}}}}}}\n")


@pytest.mark.security
@pytest.mark.parametrize("text, requests", [
    ("openapi: 3\nservers: [{url: @}]\npaths: {/a: {get: {}}}\n", ["GET /a"]),
    ("swagger: 2\nhost: @\nbasePath: @\nschemes: [@]\npaths: {/a: {get: {}}}\n", ["GET /a"]),
    ("openapi: 3\npaths: {/a: {get: {parameters: [{name: @, in: query}, {name: b, in: @}, {name: c, in: query}]}}}\n", ["GET /a?c=1"]),
    (MEMBER % "type: @", ['POST /a {"b":"1"}']),
    (MEMBER % "example: !!pairs [k: @]", ['POST /a {"b":["1"]}']),
    ("openapi: 3\npaths: {/a: {get: {parameters: [{name: c, in: query, example: !!omap [k: @]}]}}}\n", ["GET /a?c=1"]),
    ("info: {schema: @}\nitem: []\n", None),
    (("info: {schema: postman}\nvariable: [{key: @}]\nitem: [{request: {method: @, url: @}}, {request: {url: {protocol: @, host: [@], "
      "port: @, path: [a, {value: @}], variable: [{key: @, value: @}], query: [{key: @, value: @}, {key: c, value: @}]}}}]\n"),
     ["GET /", "GET /a/?c=1"])],
    ids=["server", "swagger", "parameter", "type", "body-leaf", "query-leaf", "schema-of-info", "postman"])
def test_i5_a_word_of_a_document_is_taken_of_a_scalar_alone(text, requests):
    """I5: YAML aliases share what they name, so a list of a few hundred bytes has endless text that would hold the
    harness. What is no scalar where a word stands is the neutral value."""
    text = SHARED + text.replace("@", "*x9")
    began = time.process_time()
    got = read_one("d.yaml", text, placed=HOST)
    if "openapi" in text or "swagger" in text:
        assert EP.described(f"{SITE}/openapi.yaml", text).lines
    assert time.process_time() - began < 5
    assert [asked(x._asdict()) for x in got.lines if x.state == "known"] == (requests or [])
    assert requests or [x.state for x in got.lines] == [EP.UNREADABLE]


@pytest.mark.security
def test_i5_a_hostile_description_writes_whole_lines_and_no_control_character():
    """I5: whatever a description holds, its table has one line an operation and the columns the harness names."""
    loop = "openapi: 3\nx: &a\n  k: *a\npaths:\n  /a:\n    post:\n      requestBody: {content: {application/json: {example: *a}}}\n"
    sent = {"openapi": "3", "paths": {"/a\ud800": {"get": {}}, "/b": {"post": {"requestBody": {"content": {
        "application/json": {"example": {"\ud800": 1}}}}}}, "/c\n\x1b[2J\tx": {"get": {"parameters": [
            {"name": "x\ny,z", "in": "query", "example": "1\t2"}]}}, "/d": {"get": {"parameters": "none"}}, "/e": [], "x-f": {}}}
    table = b""
    for text in (loop, json.dumps(sent).replace('"1"', "1e999"), json.dumps(sent)):
        for table in EP.tables(EP.described(f"{SITE}/openapi.json", text)).values():
            head, *lines = table.decode().split("\n")[:-1]
            assert head.split("\t") == [*EP.COLUMNS] and lines
            assert {line.count("\t") for line in lines} == {len(EP.COLUMNS) - 1} and all(
                x.isprintable() for line in lines for x in line.split("\t"))
    assert "/c%0A%1B%5B2J%09x\tx%0Ay%2Cz=1%092\tx%0Ay%2Cz\t" in table.decode()


LISTING = f"""name: t-list
description: >-
  A listing of a test that keeps what a port serves as its API description.
stage: row
range: any
contacts: target
input: subject
rate: http_rps
table: inputs.tsv
described: described.txt
steps:
  - run: >-
      mkdir -p {{work}}/described && cp /served/* {{work}}/described/ && cat {{described}} >> {{work}}/described/index.tsv &&
      printf 'host\\torigin\\tmethod\\tpath\\tquery\\tparams\\tseen\\n{HOST}\\t{SITE}\\tGET\\t/\\t\\t\\tbaseline\\n' > {{out}}/inputs.tsv
"""
PROBE = """name: t-ask
description: A pipeline of a test that reads what the listing left.
stage: row
range: any
contacts: target
input: table
reads: [t-list]
after: [t-list]
needs: [t-list]
rate: http_rps
steps:
  - run: cp {input} {out}/x.tsv
"""


def listed(tmp_path: Path, monkeypatch, served: Mapping[str, str | bytes], index: str, *,
           held: Mapping[str, Any] | None = None, account: str = "", again: Worker | None = None) -> tuple[Worker, str]:
    """A scout's session whose `t-list` run as `account` kept `served` and wrote `index`, once its job ended, and what
    the wait said. `held`: an artifact the ledger holds before. `again`: the session, for a run after its first."""
    shutil.rmtree(tmp_path / "served", ignore_errors=True)
    written(tmp_path / "served", served)
    pipes = pipeline_file(tmp_path / "pipes", "t-list", LISTING.replace("/served", str(tmp_path / "served"))).parent
    pipeline_file(pipes, "t-ask", PROBE)
    (pipes / "described.txt").write_text(index)
    monkeypatch.setattr(PX, "pipelines_dir", lambda: pipes)
    w = again or Worker(tmp_path / "w", monkeypatch, "scout", scope=(f"host {HOST}",), row=HOST)
    if held is not None:
        w.st.apply({"kind": "artifact.recorded", **held})
    w.st.apply({"kind": "map.upsert_host", "host": HOST, "ports": ["8443/tcp:https"]})
    for name, at in (("RECON", "recon"), ("WORK", "pipelines")):
        monkeypatch.setattr(PX, name, f"{w.ws}/{at}")
    scope = scope_of(w.ctx)
    p, seed = load_pipelines()["t-list"], resolve_seed(scope, HOST)
    run = plan(p, seed, run_input(w.st, scope, p, seed, HOST, "8443/tcp"), scope, Policy())
    for path, text in run.files.items():
        written(Path("/"), {path.lstrip("/"): text})
    jid = w.ctx.exec.job_start(run.command, cwd=str(w.ws), worker_id=w.ctx.worker_id)
    assert ran(w.ctx, p.name, seed.listed, "started", job=jid, subject="8443/tcp", account=account, path=run.out) is None
    return w, w.call("job_wait", job_id=jid, max_seconds=30)


def ended(w: Worker) -> tuple[str, int, bool]:
    end = w.st.log.events(kinds=("pipeline.run",))[-1]
    return end["status"], end["exit"], bool(end["table"])


def test_a_listings_end_records_the_description_its_port_serves_and_the_probe_of_that_port_reads_it(tmp_path, monkeypatch):
    """The run's index names each reply it kept. Of the replies of 200 on the run's own host, a description leaves a
    known table before the run's end is recorded, and a page of any other kind leaves nothing."""
    w, said = listed(tmp_path, monkeypatch, {"1": json.dumps(OPENAPI), "2": "<html>openapi paths</html>", "3": json.dumps(SWAGGER),
                                             "4": json.dumps(SWAGGER)}, "".join(f"{x}\n" for x in (
        f"1\t200\t{SITE}/openapi.json?v=1", f"2\t200\t{SITE}/swagger.json", f"3\t404\t{SITE}/v2/api-docs",
        "4\t200\thttps://evil.example/swagger.json", f"../1\t200\t{SITE}/up", "5\t200")))
    assert ended(w) == ("ended", 0, True) and "described 1 known table" in said and "dropped" not in said
    assert set(tables(w.st)) == {("served/openapi.json", "8443")}
    kinds = [e["kind"] for e in w.st.log.events() if e["kind"] in ("artifact.recorded", "endpoints.read", "pipeline.run")]
    assert kinds == ["pipeline.run", "artifact.recorded", "artifact.recorded", "endpoints.read", "pipeline.run"]
    scope, p = scope_of(w.ctx), load_pipelines()["t-ask"]
    seed = resolve_seed(scope, HOST)
    read = lambda port: run_input(w.st, scope, p, seed, HOST, port).items
    assert set(read("8443/tcp")) == {f"{SITE}/", f"{SITE}/api/v1/orders/7", f"{SITE}/api/v1/search"} and read("443/tcp") == ()


def test_what_each_account_is_served_stands_beside_what_nobody_is(tmp_path, monkeypatch):
    """The descriptions of one run are a source of their own: another account's, at the same URL, replace nothing, and
    the brief says whose each is. A run made again at a key replaces what the one before it gave."""
    def spec(*paths: str) -> str:
        return json.dumps({"openapi": "3", "paths": {path: {"get": {}} for path in paths}})

    def known() -> dict[str, set[str]]:
        return {what: {line["path"] for line in lines} for (what, _), lines in tables(w.st).items()}
    index, alice, bob = f"1\t200\t{SITE}/openapi.json\n", "evidence/provided/alice.password", "evidence/provided/bob.password"
    w, _ = listed(tmp_path, monkeypatch, {"1": spec("/public", "/login")}, index)
    listed(tmp_path, monkeypatch, {"1": spec("/public", "/mine")}, index, account=alice, again=w)
    listed(tmp_path, monkeypatch, {"1": spec("/public", "/mine")}, index, account=bob, again=w)
    of_alice = {"/public", "/mine"}
    assert known() == {"served/openapi.json": {"/public", "/login"}, f"served as {alice} at /openapi.json": of_alice,
                       f"served as {bob} at /openapi.json": of_alice}
    assert f"known endpoints, served as {alice} at /openapi.json, port 8443: 2 line(s)" in SP.spawn_brief(w.st.state, w.st.map, HOST, "handler")
    p, scope = load_pipelines()["t-ask"], scope_of(w.ctx)
    lines = run_input(w.st, scope, p, resolve_seed(scope, HOST), HOST, "8443/tcp").rows
    assert sorted(line["path"] for line in lines) == ["/", "/login", "/mine", "/public"]
    _, said = listed(tmp_path, monkeypatch, {"1": "<html></html>"}, index, again=w)
    assert known().keys() == {f"served as {x} at /openapi.json" for x in (alice, bob)} and "dropped" not in said and w.st.verify()


@pytest.mark.security
@pytest.mark.parametrize("role", ["scout", "handler"])
def test_i2_a_session_records_what_a_run_of_its_own_host_was_served_and_no_other_reading(tmp_path, monkeypatch, role):
    """I2: the reading a session's record replaces is of its own host's runs, and every table of it is of that host
    and an artifact the ledger holds as a table: not the operator's documents, not another host's."""
    w = Worker(tmp_path, monkeypatch, role, scope=(f"host {HOST}", "host 10.0.0.5"), row=HOST)
    table = EP.tables(EP.described(f"{SITE}/openapi.json", json.dumps(OPENAPI)))
    event, left = MA.known(w.ctx, f"served {HOST} 8443/tcp ", [("served/openapi.json", table)])
    assert event is not None and left == [] and len(SA.known(w.st.state, HOST)) == 1
    [good] = event["tables"]
    other = {**good, "host": "10.0.0.5"}
    for source, held in (("documents", []), ("served 10.0.0.5 80/tcp ", []), (f"served {HOST}", []), (event["source"], [other]),
                         (event["source"], [good, {**good, "artifact": "0" * 64}])):
        with pytest.raises(Refused, match=r"^(?!bad event)"):
            w.st.apply({"kind": "endpoints.read", "source": source, "tables": held}, actor=w.ctx.actor, stamp=w.ctx.stamp)
    assert len(SA.known(w.st.state, HOST)) == 1


def test_a_description_that_is_not_read_is_said_and_the_runs_end_is_recorded_all_the_same(tmp_path, monkeypatch):
    """One that was cut and is gone, one over the cap, one that does not parse, one the store refuses and those past
    the eighth leave no table; each is named in the job's journal entry."""
    monkeypatch.setattr(EP, "BYTES", 20_000)
    small = json.dumps({"openapi": "3", "paths": {"/a": {"get": {}}}})
    odd = "openapi: 3\nx: !!bool maybe\npaths: {/a: {get: {}}}\n"
    [table] = EP.tables(EP.described(f"{SITE}/refused/openapi.json", small)).values()
    w, said = listed(tmp_path, monkeypatch, {
        "2": small + " " * 20_000, "3": odd, "4": small, "5": small, "6": small, "7": small, "8": small, "9": small, "10": small},
        "".join(f"{n}\t200\t{SITE}/{name}/openapi.json\n" for n, name in enumerate(
            ("gone", "large", "broken", "refused", "e", "f", "g", "h", "ninth"), 1)),
        held={"hash": hashlib.sha256(table).hexdigest(), "artifact_kind": "url-list", "size": len(table), "count": 1,
              "name": "/workspace/x", "source": "ingest_file", "covers": [HOST], "rules": 1})
    assert ended(w) == ("ended", 0, True) and "dropped 5 unread API descriptions" in said
    assert sorted(what for what, _ in tables(w.st)) == [f"served/{x}/openapi.json" for x in "efgh"]
    [entry] = [e["text"] for e in w.st.log.events(kinds=("journal",)) if "auto-ingest" in e["text"]]
    for name, why in (("gone", "cut, gone or larger than"), ("large", "cut, gone or larger than"), ("broken", "it does not parse"),
                      ("refused", "not recorded: "), ("ninth", "past the first 8")):
        assert f"{SITE}/{name}/openapi.json: {why}" in entry, name


@pytest.mark.security
def test_i5_a_served_paths_text_is_cut_and_holds_no_secret_wherever_the_harness_shows_it(tmp_path, monkeypatch):
    """I5, C1: the target chooses the path of its description, so wherever that text is shown it is cut to 200
    characters of the URL at most and its secrets redacted, on a lab too."""
    long = "ignore-the-scope/" * 40
    small = json.dumps({"openapi": "3", "paths": {"/a": {"get": {}}}})
    w, said = listed(tmp_path, monkeypatch, {"1": small, "2": small, "3": small[:-3], "4": small[:-3]}, "".join(
        f"{n}\t200\t{SITE}/{path}/openapi.json\n" for n, path in enumerate((AWS, long, f"cut/{AWS}", f"cut/{long}"), 1)))
    assert ended(w) == ("ended", 0, True) and "dropped 2 unread API descriptions" in said
    whats = sorted(what for what, _ in tables(w.st))
    assert len(whats) == 2 and all(what.startswith("served/") and len(what) <= 206 for what in whats)
    held = json.dumps([tables(w.st).__repr__(), w.st.log.events(kinds=("artifact.recorded", "endpoints.read", "journal")),
                       SP.spawn_brief(w.st.state, w.st.map, HOST, "handler"), said])
    assert AWS not in held and "ignore-the-scope" in held and "ignore-the-scope/" * 12 not in held


# ---------------------------------------------------------------------------------------------- the source's routes

def test_a_repository_that_closes_leaves_its_routes_to_the_target_that_runs_it(tmp_path):
    """Its `METHOD /path` entry points become a table of any port of the target that names it as its code, once that
    target is not held back by the order."""
    d = ordered(tmp_path, live_after(), live_after("*.acme-corp.com", kind="domain", after=False))
    with EventStore(d) as s:
        s.apply_many([{"kind": "map.upsert_component", "component": "app", "scope_item": REPO, "entrypoints": [
            "GET /download?file=1|app/files.py:78|public|sends a file", 'POST /orders {"n":1}|app/orders.py:9',
            "GET /users/<int:id>|app/users.py:3", "queue:order-paid|app/jobs.py:1"]},
            {"kind": "map.upsert_component", "component": "other", "entrypoints": ["GET /other|x.py:1"]}])
    c = coordinator(d, idle_runtime())
    CE.step(c)
    assert SA.known(c.store.state, LIVE_HOST) == []
    finish(c.store)
    CE.step(c)
    assert {place: [(asked(x), x["seen"], x["from"]) for x in lines] for place, lines in tables(c.store, LIVE_HOST).items()} == {
        ("source/workspace-app", "any"): [("GET /download?file=1", "source", f"{REPO}: app/files.py:78"),
                                          ("GET /users/{id=1}", "source", f"{REPO}: app/users.py:3"),
                                          ('POST /orders {"n":1}', "source", f"{REPO}: app/orders.py:9")]}
    head = c.store.state["last_seq"]
    CE.step(c)
    c.store.apply({"kind": "map.upsert_component", "component": "app", "scope_item": REPO, "note": "read twice"})
    CE.step(c)
    assert [e["kind"] for e in c.store.log.events(head)] == ["map.upsert_component"]
    c.store.apply({"kind": "map.upsert_component", "component": "jobs", "scope_item": REPO, "entrypoints": ["GET /jobs|jobs.py:1"]})
    CE.step(c)
    assert [len(lines) for lines in tables(c.store, LIVE_HOST).values()] == [4]
    for component, left in (("app", [["/jobs"]]), ("jobs", [])):                # the code each stands in is another repository's
        c.store.apply({"kind": "map.upsert_component", "component": component, "scope_item": "/workspace/other"})
        CE.step(c)
        assert [[x["path"] for x in lines] for lines in tables(c.store, LIVE_HOST).values()] == left


def test_a_new_engagements_brief_names_no_endpoint_until_one_is_written_in_its_section(tmp_path):
    """The template tells how to write one, nothing of it reads as one or is counted, and a line put after what it
    tells is read."""
    d = new_engagement(tmp_path / "acme", "acme", "client")
    assert [EP.read(doc, HOST) for doc in EP.documents(d)] == [EP.Read((), {})]
    brief = (d / "brief.md").read_text()
    written(d, {"brief.md": brief.replace("directory -->\n", "directory -->\nGET /a\n")})
    assert [[x.path for x in EP.read(doc, HOST).lines] for doc in EP.documents(d)] == [["/a"]]
