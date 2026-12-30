"""The files a recon asks each web endpoint for: the list, content/pipelines/exposed-files.tsv, and what the
harness's own templates of it judge, read by the rules it is written with. nuclei's own reading is
tests/integration/test_exposed_files.py."""
from __future__ import annotations

import re
import subprocess
import sys
from collections import Counter
from collections.abc import Iterator

import pytest
import yaml
from fixtures.exposed_site import LEFT, WALLS, Reply

from magi.exec.pipelines import pipelines_dir
from magi.exec.programs import PROGRAMS

ROWS = [line.split("\t") for line in (pipelines_dir() / "exposed-files.tsv").read_text().splitlines() if not line.startswith("#")]
PAGES = {name: pages.split(",") for name, pages, _why in ROWS}
# the harness's own templates, by id
OWN = {text.partition("\n")[0]: text.partition("\n")[2]
       for text in (pipelines_dir() / "exposed-files.nuclei").read_text().split("\n--- # ")[1:]}
OWN_PAGES = [page for name in OWN for page in PAGES[name]]


def test_the_list_asks_an_endpoint_for_thirty_pages_at_most_and_for_none_twice():
    asked = Counter(page for pages in PAGES.values() for page in pages)
    assert len(PAGES) == len(ROWS) and all(why.strip() for *_, why in ROWS)
    assert set(asked.values()) == {1} and len(asked) <= 30 and all(page.startswith("/") for page in asked)


@pytest.mark.parametrize("name", OWN)
def test_the_harness_own_template_sends_no_login_and_asks_for_the_pages_of_its_row_alone(tmp_path, name):
    """Read by the program that reads the scans' templates."""
    (tmp_path / f"{name}.yaml").write_text(OWN[name])
    (tmp_path / "picked.txt").write_text(f"{name}.yaml\n")
    reader = [sys.executable, "-I", str(PROGRAMS["sends_login"]), str(tmp_path), str(tmp_path / "picked.txt")]
    for without in (None, *PAGES[name]):
        known = ",".join(page for page in PAGES[name] if page != without)
        done = subprocess.run([*reader, str(tmp_path / "elsewhere.txt"), known], check=False, capture_output=True, text=True, timeout=60)
        assert (done.returncode, done.stdout, done.stderr) == (0, "", "")
        assert (tmp_path / "elsewhere.txt").read_text() == ("" if without is None else f"{tmp_path}/{name}.yaml\n")


def _matched(answer: dict[str, Reply] | Reply) -> Iterator[str]:
    """The pages the templates match on a server that has those of `answer`, or gives `answer` for every path."""
    def holds(rule: dict, reply: Reply, most: int | None) -> bool:
        status, _, body = reply
        body = body[:most]
        if rule["type"] == "status":
            return status in rule["status"]
        found = {"binary": lambda x: bytes.fromhex(x) in body,
                 "regex": lambda x: re.search(x, body.decode("utf-8", "replace")) is not None}[rule["type"]]
        return (all if rule.get("condition") == "and" else any)(map(found, rule[rule["type"]]))
    for block in (block for text in OWN.values() for block in yaml.safe_load(text)["http"]):
        assert block["matchers-condition"] == "and" and any(rule["type"] != "status" for rule in block["matchers"])
        for path in (p.removeprefix("{{BaseURL}}") for p in block["path"]):
            reply = answer.get(path, (404, "", b"")) if isinstance(answer, dict) else answer
            if all(holds(rule, reply, block.get("max-size")) for rule in block["matchers"]):
                yield path


def test_the_harness_own_template_matches_each_file_that_lies_there():
    assert sorted(_matched(LEFT)) == sorted(OWN_PAGES)


@pytest.mark.parametrize("wall", WALLS)
def test_a_server_that_answers_every_path_alike_matches_nothing(wall):
    assert list(_matched(WALLS[wall])) == []


@pytest.mark.parametrize(("page", "body", "left"), [
    ("/.git/HEAD", "3f786850e387550fdab836ed7e6dc881de23001b\n", True),                    # a commit checked out by itself
    ("/backup.sql", "CREATE TABLE users (id INTEGER);\n", True),
    ("/backup.sql", "/* x */\nBEGIN TRANSACTION;\ninsert into users values (1);\n", True),
    ("/backup.sql", "How to CREATE TABLE users\n", False),
    ("/config.json", '{"ConnectionStrings": {"Main": "Server=db"}}', True),
    ("/config.json", '{"aws_secret_access_key": "x-of-the-store"}', True),
    # what an application publishes for its own use
    ("/config.json", '{"routes": {"forgotPassword": "/forgot-password", "password": "/password"}}', False),
    ("/config.json", '{"clientId": "x-of-the-app", "apiKey": "AIza-of-the-page", "labels": {"password": "Your password"}}', False)])
def test_the_harness_own_template_tells_a_file_by_what_only_it_holds(page, body, left):
    assert list(_matched({page: (200, "text/plain", body.encode())})) == ([page] if left else [])
