"""The comparison of accounts (`app-access`, ADR-0063): what a start asks a portal, as whom, and what its table
says. The command a start gives the pod is run by real `curl` and `jq` against a loopback server that stands
in for the host."""
import os
import random
import re
import signal
import subprocess
from collections import Counter
from collections.abc import Callable, Iterable
from email.message import Message
from pathlib import Path
from typing import Any, cast

import pytest
from fixtures.ledger_seed import provided
from fixtures.pipelines import JobPod, left_table
from fixtures.scope import scope_check
from fixtures.worker import caller, mcp_over, refused_text, tool_text, worker_ctx
from test_pipeline_gate import HOSTILE, OPTIONS, REFUSED, site, urls_of

from magi.engagement.models import Probe, ScanPolicy
from magi.exec.pipelines import CANARY_EVERY, PROBED_MAX, REPLY_BYTES, Policy
from magi.exec.programs import PROGRAMS

HOST, ORIGIN, NOT_HERE = "10.0.0.5", "http://10.0.0.5", "/not-here"
COLUMNS = ("host", "origin", "method", "path", "query", "place", "owner", "asker", "state", "owner_status", "owner_length",
           "status", "length")
WHOSE = {"1001": "alice", "1003": "alice", "1005": "alice", "1002": "bob", "1004": "bob", "1006": "bob", "1008": "carol"}
Asked = tuple[str, str, str]              # who asked, the method, the path and query


def session_of(who: str, n: int = 1) -> str:
    """The reference of `who`'s `n`th session file."""
    return f"loot/{who}-{n}.headers"


class Portal:
    """A shop whose invoices any signed-in reader gets, and whose orders and parcels only their buyer does. `asked`
    is every request, `out` the accounts signed out."""

    def __init__(self) -> None:
        self.asked: list[Asked] = []
        self.out: set[str] = set()
        self.headers: list[Message] = []
        self.each: Callable[[int], None] = lambda n: None

    def answer(self, target: str, body: bytes) -> tuple[int, bytes]:
        at = self.headers[-1]
        found = re.search(r"sid=([a-z]+)", at.get("cookie") or "")
        who = found[1] if found and found[1] not in self.out else ""
        self.asked.append((found[1] if found else "nobody", "GET", target))
        self.each(len(self.asked))
        page = lambda text: f"<nav>Shop, {who or 'guest'}</nav>\n<i>{len(self.asked)}</i>{text}".encode()
        path = target.partition("?")[0]
        kind, _, number = path.rpartition("/")
        if path == "/logout":
            self.out.add(who)
        if path == "/account" or kind in ("/api/v1/invoices", "/orders", "/parcels"):
            if not who:
                return 302, b""
            mine = WHOSE.get(number) == who
            if path == "/account":
                return 200, page("<h1>Yours</h1>")
            if kind == "/api/v1/invoices" and number in WHOSE:
                return 200, f'{{"number":{number},"total":"{number[-1]},50"}}'.encode()
            if kind == "/orders" and mine:
                return 200, page(f"<h1>Order {number}</h1><p>to {WHOSE[number]} street</p>")
            if kind == "/parcels":
                return 200, page(f"<h1>Parcel {number}</h1><p>at the door</p>" if mine else "<p>Not your parcel</p>")
        elif kind == "/news":
            return 200, page(f"<h1>News {number}</h1>")
        return 404, page("<h1>No such page</h1>")


PAGES = ("/api/v1/invoices/{} link 200", "/orders/{} link 200", "/parcels/{} link 200")


def pages_of(who: str) -> list[str]:
    """What a crawl as `who` lists of the shop."""
    numbers = [n for n, buyer in WHOSE.items() if buyer == who]
    return ["GET /account link 200", "GET /news/7 link 200", *(f"GET {p.format(n)}" for p in PAGES for n in numbers),
            *(f"POST /orders/{n}/cancel form " for n in numbers), "GET /logout?back=1 link 200",
            "GET /api/v1/orders/{p1=1} script ", f"GET /orders/{numbers[0]}/more link,discovery 404"]


class Row:
    """A handler's session on the row of the shop, whose accounts are `buyers`, and the pod its starts write to."""

    def __init__(self, tmp_path: Path, *buyers: str, probe: Probe = "safe", **scan: Any) -> None:
        self.dir, self.pod = tmp_path, JobPod()
        ctx = self.ctx = worker_ctx(tmp_path, "handler", row=HOST)
        ctx.scope, ctx.exec = scope_check(f"host {HOST}"), cast(Any, self.pod)
        ctx.pipeline_policy, ctx.auto_gates = Policy(ScanPolicy(probe=probe, **{"http_rps": 1000, **scan})), frozenset({"cred-use"})
        provided(ctx.store, *buyers, sharing="shared")
        self.lists("", "GET / link 200", "GET /news/7 link 200", "GET /account discovery 302")

    def signs_in(self, who: str, n: int = 1) -> str:
        """`who`'s `n`th session, its file in the pod and its token in the ledger; its reference."""
        ref = session_of(who, n)
        file = self.dir / "pod" / ref
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(f"Cookie: sid={who}\n")
        self.ctx.store.apply({"kind": "cred.set", "cred": ref, "type": "token", "found_on": HOST,
                              "derived_from": f"evidence/provided/{who}.password"})
        return ref

    def lists(self, account: str, *pages: str) -> None:
        """A finished crawl as `account` whose table holds `pages`: method, path and query, how seen, status."""
        lines = [" ".join([HOST, ORIGIN, m, *(target.partition("?")[::2]), "", seen, status])
                 for m, target, seen, status in (p.split(" ") for p in (*pages, f"GET {NOT_HERE} baseline 404"))]
        left_table(self.ctx.store, "app-inputs-as" if account else "app-inputs", HOST, "host origin method path query params seen status",
                   *lines, account=account, subject="" if account else "80/tcp")

    def start(self, ref: str) -> str:
        return tool_text(caller(mcp_over(self.ctx, self.pod))("pipeline_start", pipeline="app-access", seed=HOST, account=ref))

    def written(self, name: str) -> str:
        """The file `name` of the newest start."""
        return [text for path, text in self.pod.files.items() if path.endswith(f"/{name}")][-1]

    def command(self, origin: str) -> str:
        """The newest start's command, its files laid under `dir`, with `origin` in the host's place."""
        here = str(self.dir / "pod")
        for path, text in self.pod.files.items():
            f = Path(path.replace("/workspace", here, 1))
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_text(text.replace("/workspace", here).replace(f'"{ORIGIN}', f'"{origin}'))
        return self.pod.jobs[-1][0].replace("/workspace", here)

    def table(self) -> list[dict[str, str]]:
        [path] = re.findall(r"/workspace/recon/\S+/access\.tsv", self.pod.jobs[-1][0])
        head, *lines = Path(path.replace("/workspace", str(self.dir / "pod"))).read_text().splitlines()
        assert tuple(head.split("\t")) == COLUMNS
        return [dict(zip(COLUMNS, line.split("\t"), strict=True)) for line in lines]

    def compares(self, ref: str, shop: Portal) -> list[dict[str, str]]:
        """The table of a run as `ref` on `shop`."""
        assert "Next: job_wait" in (said := self.start(ref)), said
        with site(shop.answer, shop.headers) as (origin, _):
            subprocess.run(["bash", "-c", self.command(origin)], check=True, timeout=60)
        return self.table()


def two(tmp_path: Path, **kw: Any) -> tuple[Row, str, str]:
    """A row whose two buyers were signed in and listed."""
    row = Row(tmp_path, "alice", "bob", **kw)
    alice, bob = row.signs_in("alice"), row.signs_in("bob")
    row.lists(alice, *pages_of("alice"))
    row.lists(bob, *pages_of("bob"))
    return row, alice, bob


def states(lines: Iterable[dict[str, str]], asker: str) -> dict[str, set[str]]:
    """The words of each place where `asker` is the one who asked."""
    out: dict[str, set[str]] = {}
    for line in lines:
        if line["asker"] == asker:
            out.setdefault(line["place"], set()).add(line["state"])
    return out


@pytest.mark.security
@pytest.mark.parametrize("probe", ["safe", "forms", "all"])
def test_s5_a_comparison_asks_an_accounts_own_requests_with_get_alone_and_unchanged_at_every_level(tmp_path, probe):
    """S5: a comparison sends only listed GETs, unchanged, none that changes, signs out or only a script names:
    twice as the owner, once as the other and nobody, two of a kind, at the policy's rate."""
    row, alice, _ = two(tmp_path, probe=probe, http_rps=900)
    shop = Portal()
    lines = row.compares(alice, shop)
    assert set(re.findall(r'^request = "(.*)"$', row.written("requests.curl"), re.MULTILINE)) == {"GET"}
    assert "data-raw" not in row.written("requests.curl") and "curl -q -sS --rate 900/s " in row.pod.jobs[-1][0]
    listed = {target for who in ("alice", "bob") for page in pages_of(who) if page.startswith("GET") for target in [page.split(" ")[1]]}
    asked = Counter(shop.asked)
    assert {target for _, _, target in asked} <= {*listed, NOT_HERE} and not any("logout" in t or "{" in t for _, _, t in asked)
    for who, other in (("alice", "bob"), ("bob", "alice")):
        first, *_, last = [n for n, buyer in WHOSE.items() if buyer == who]
        for kind in ("/api/v1/invoices", "/orders", "/parcels"):
            assert {t for _, _, t in asked if t.startswith(f"{kind}/") and WHOSE.get(t.rpartition("/")[2]) == who} == {
                f"{kind}/{first}", f"{kind}/{last}"}
            assert [asked[by, "GET", f"{kind}/{first}"] for by in (who, other, "nobody")] == [2, 1, 1]
    assert {line["state"] for line in lines if line["method"] == "POST"} == {"not probed: changes state"}


@pytest.mark.security
def test_s5_a_comparison_starts_nothing_while_the_scan_policy_has_probe_off(tmp_path):
    row, alice, _ = two(tmp_path, probe="off")
    said = refused_text(caller(mcp_over(row.ctx, row.pod))("pipeline_start", pipeline="app-access", seed=HOST, account=alice))
    assert "probe: off" in said and row.pod.jobs == [] and row.pod.files == {}
    assert row.ctx.store.log.events(kinds=("cred.use",)) == []


@pytest.mark.security
def test_s5_a_comparison_sends_at_most_200_own_requests_and_says_which_it_left(tmp_path):
    """S5: the requests past `PROBED_MAX` are marked "over the bound"."""
    row = Row(tmp_path, "alice", "bob")
    refs = [row.signs_in(who) for who in ("alice", "bob")]
    word = lambda n: "".join(chr(97 + int(d)) for d in f"{n:03d}")
    for k, ref in enumerate(refs):
        row.lists(ref, "GET /account link 200", *(f"GET /{word(n)}/{i}{k} link 200" for n in range(120) for i in (1, 2, 3)))
    row.start(refs[0])
    order = [line.split("\t") for line in row.written("order.tsv").splitlines()[1:]]
    sent = {line[0] for line in order if line[4] == ""}
    assert len(sent) == PROBED_MAX and {line[4] for line in order} == {"", "over the bound"}
    assert len({line[0] for line in order}) == 2 * 2 * 120
    urls = Counter(urls_of(row.written("requests.curl")))
    checks = urls.pop(f"{ORIGIN}/account")
    assert urls.pop(f"{ORIGIN}{NOT_HERE}") == 3 and set(urls.values()) == {4} and len(urls) == PROBED_MAX
    assert checks <= 3 * PROBED_MAX // CANARY_EVERY + 2


@pytest.mark.security
def test_s1_a_comparison_asks_the_rows_host_alone_whatever_a_page_listed(tmp_path):
    """S1: a path is the target's text; it adds no option, scheme or host to the requests, and another host's line
    is not asked."""
    row = Row(tmp_path, "alice")
    alice = row.signs_in("alice")
    texts = [t for t in (*HOSTILE, *REFUSED) if not set(t) & set(" \n\t\r")]
    row.lists(alice, *(f"GET {t} link 200" for t in texts))
    away = [f"{host} http://{at} GET /x{n}   link 200" for n, (host, at) in enumerate(
        [("evil.test", "evil.test"), (HOST, "evil.test"), (HOST, f"{HOST}@evil.test"), (HOST, f"{HOST}.evil.test")])]
    left_table(row.ctx.store, "app-inputs-as", HOST, "host origin method path query params seen status", *away,
               f"{HOST} {ORIGIN} GET /own   link 200", account=row.signs_in("alice", 2))
    row.start(alice)
    text = row.written("requests.curl")
    assert {line.partition(" = ")[0] for line in text.splitlines()} <= OPTIONS - {"output", "data-raw"} | {"header", "max-filesize"}
    asked = urls_of(text)
    assert f"{ORIGIN}/own" in asked and {re.sub(r"^(http://[^/]*)/.*", r"\1", url, flags=re.DOTALL) for url in asked} == {ORIGIN}


@pytest.mark.parametrize("way", ["link", "browser"])
def test_the_second_accounts_run_shows_who_reads_anothers_record_both_ways_and_nothing_else(tmp_path, way):
    """What a page asks in a browser is its account's own, as what it links is. The first account's run has nobody
    but nobody to compare with, and says so."""
    row = Row(tmp_path, "alice", "bob")
    alice = row.signs_in("alice")
    row.lists(alice, *(p.replace(" link ", f" {way} ") for p in pages_of("alice")), "GET /news/1001 link 200", "GET /news/1003 link 200")
    first = row.compares(alice, shop := Portal())
    assert states(first, "nobody") == {"/api/v1/invoices/*": {"refused"}, "/orders/*": {"refused"}, "/parcels/*": {"refused"},
                                       "/news/*": {"anybody's"}, "/orders/1001/more": {"not probed: owner refused"}}
    assert {line["state"] for line in first if line["asker"] == "" and "orders/*" in line["place"]} == {
        "not probed: one account", "not probed: changes state"}
    bob = row.signs_in("bob")
    row.lists(bob, *(p.replace(" link ", f" {way} ") for p in pages_of("bob")))
    shop.asked.clear()
    second = row.compares(bob, shop)
    for owner, asker in ((alice, bob), (bob, alice)):
        found = states((line for line in second if line["owner"] == owner), asker)
        assert found.pop("/news/*", {"anybody's"}) == {"anybody's"} and found.popitem()[1] == {"not probed: owner refused"}
        assert found == {"/api/v1/invoices/*": {"owner's"}, "/orders/*": {"refused"}, "/parcels/*": {"differs"}}
    # its own 7 requests and the other's 9 as owner twice, as the other and as nobody, the path that does not exist as each of
    # the three, and two looks at the page only an account reads as each, along the way and at the end
    assert len(shop.asked) == 16 * 4 + 3 + 2 * 2
    assert "one account" not in str(second) and "owner's" not in str(first)


@pytest.mark.security
def test_s5_what_a_listing_names_below_a_path_that_refused_an_account_goes_to_that_account_and_nobody(tmp_path):
    """S5: a script everybody is served names pages below `/manage`, which refused both buyers. Each is asked with
    GET; a script's placeholder, a change and a page beside the path are not asked."""
    row, shop = Row(tmp_path, "alice", "bob"), Portal()
    row.lists("", "GET / link 200", "GET /account discovery 302", *(f"GET /manage/{x} script " for x in (
        "reports/export", "users", "help", "orders/{p1=1}", "find?q=1")), "GET /managers string ", "POST /manage/users script ",
        "GET /own/me script ")
    refs = [row.signs_in(who) for who in ("alice", "bob")]
    for ref in refs:
        row.lists(ref, "GET /account link 200", "GET / link 403", "GET /manage script 403", "GET /own script 401", "GET /own/me link 200")
    plain = shop.answer

    def answer(target: str, body: bytes) -> tuple[int, bytes]:
        status, page = plain(target, body)
        who = shop.asked[-1][0]
        if target in ("/manage/reports/export", "/manage/help"):
            return (200, b"number,total") if who != "nobody" or target.endswith("help") else (302, b"")
        return (403, b"no") if target.startswith("/manage") else (status, page)
    shop.answer = answer
    lines = row.compares(refs[1], shop)
    assert {(line["place"], line["owner"], line["asker"], line["state"]) for line in lines} == {
        *(("/manage/reports/export", "", ref, "below a refusal") for ref in refs), ("/manage/reports/export", "", "nobody", "refused"),
        *(("/manage/users", "", by, "refused") for by in (*refs, "nobody")),
        *(("/manage/help", "", by, "anybody's") for by in (*refs, "nobody"))}
    asked = Counter(shop.asked)
    assert {t for _, _, t in asked} == {"/manage/reports/export", "/manage/users", "/manage/help", "/account", NOT_HERE}
    assert [asked[who, "GET", "/manage/users"] for who in ("alice", "bob", "nobody")] == [1, 1, 2]
    assert set(re.findall(r'^request = "(.*)"$', row.written("requests.curl"), re.MULTILINE)) == {"GET"}


def test_a_renewed_session_is_the_same_account_and_another_account_is_asked_with_the_one_its_newest_listing_was_made_with(tmp_path):
    row = Row(tmp_path, "alice", "bob")
    old = row.signs_in("alice")
    row.lists(old, *pages_of("alice"))
    new = row.signs_in("alice", 2)
    row.lists(new, *pages_of("alice"))
    lines = row.compares(new, Portal())
    assert {(line["owner"], line["asker"]) for line in lines} == {(new, "nobody"), (new, "")}, "alone, and not with itself"
    assert old not in row.written("requests.curl")
    bob = row.signs_in("bob")
    row.lists(bob, *pages_of("bob"))
    row.signs_in("alice", 3)                 # recorded last, and no listing was made with it
    row.start(bob)
    assert set(re.findall(r"@/workspace/(.+)\"", row.written("requests.curl"))) == {bob, new}
    stray = "loot/found.headers"
    row.ctx.store.apply({"kind": "cred.set", "cred": stray, "type": "token", "found_on": HOST})
    row.lists(stray, *pages_of("alice"))
    jobs, uses = len(row.pod.jobs), len(row.ctx.store.log.events(kinds=("cred.use",)))
    said = refused_text(caller(mcp_over(row.ctx, row.pod))("pipeline_start", pipeline="app-access", seed=HOST, account=stray))
    assert "does not say which one this session is of" in said
    assert (len(row.pod.jobs), len(row.ctx.store.log.events(kinds=("cred.use",)))) == (jobs, uses)


def test_a_third_accounts_run_compares_it_with_each_of_the_two_and_not_these_again(tmp_path):
    row = Row(tmp_path, "alice", "bob", "carol")
    refs = {who: row.signs_in(who) for who in ("alice", "bob", "carol")}
    for who, ref in refs.items():
        row.lists(ref, *pages_of(who))
    lines = row.compares(refs["carol"], Portal())
    pairs = {(line["owner"], line["asker"]) for line in lines if line["place"].startswith("/orders/") and line["method"] == "GET"}
    a, b, c = refs.values()
    assert pairs == {(c, a), (c, b), (a, c), (b, c), (a, "nobody"), (b, "nobody"), (c, "nobody")}


@pytest.mark.parametrize("others", [True, False], ids=["a third account", "nobody else"])
@pytest.mark.parametrize("why", [
    {"cred": "evidence/provided/carol.password", "status": "denied"}, {"cred": "evidence/provided/carol.password", "status": "pending"},
    {"cred": "evidence/provided/carol.password", "sharing": "exclusive"}, {"cred": session_of("carol"), "status": "denied"}],
    ids=["denied", "not-logged-in", "its-session-retired", "its-session-denied"])
def test_an_account_that_is_not_in_use_is_left_out_and_named_and_the_others_are_compared(tmp_path, why, others):
    """Carol listed the host and may not be used since: nothing is asked as her or with her session, and the table
    names her."""
    row = Row(tmp_path, *(buyers := ("alice", "bob", "carol") if others else ("alice", "carol")))
    refs = {who: row.signs_in(who) for who in buyers}
    for who, ref in refs.items():
        row.lists(ref, *pages_of(who))
    row.ctx.store.apply({"kind": "account.set", **why})
    lines = [line for line in row.compares(refs["alice"], Portal()) if line["method"] == "GET" and line["place"].startswith("/orders/*")]
    a, b, c = refs["alice"], refs.get("bob"), refs["carol"]
    assert {(line["owner"], line["asker"]) for line in lines} == {
        (a, "nobody"), (a, c), *({(a, b), (b, a), (b, "nobody")} if b else ())}
    assert {line["state"] for line in lines if line["asker"] == c} == {"not probed: account not in use"}
    assert c not in row.written("requests.curl")
    assert {e["cred"] for e in row.ctx.store.log.events(kinds=("cred.use",))} == {*refs.values()} - {c}


@pytest.mark.parametrize(("ended", "check"), [("alice", "a redirect"), ("bob", "a redirect"), ("bob", "no reply"), ("bob", "a reply over the bound")])
def test_a_refusal_after_a_session_ended_is_no_refusal(tmp_path, ended, check):
    """A signed-out account is answered as nobody is, so no line of it reads `refused` past the last page it still
    read, however the look that tells it fails."""
    row, alice, bob = two(tmp_path)
    shop, early = Portal(), set[str]()
    plain = shop.answer

    def answer(target: str, body: bytes) -> tuple[int, bytes]:
        got = plain(target, body)
        if target != "/account" or shop.asked[-1][0] not in shop.out or check == "a redirect":
            return got
        if check == "no reply":
            raise ConnectionAbortedError
        return 200, b"x" * (REPLY_BYTES + 1)
    shop.answer = answer

    def signs_out(n: int) -> None:
        if check == "a redirect":
            if n == 33:                      # both accounts read their own twice, and the others began to ask
                shop.out.add(ended)
        elif (ended, "GET", "/account") in shop.asked[:-1] and not shop.out:
            shop.out.add(ended)
            early.update(target for who, _, target in shop.asked[:-1] if who == ended)
    shop.each = signs_out
    lines = [line for line in row.compares(bob, shop) if line["method"] == "GET"]
    gone = {"alice": alice, "bob": bob}[ended]
    after = [line for line in lines if line["asker"] == gone and line["path"] not in early]
    assert after and {line["state"] for line in after} <= {"logged out", "owner's"}
    assert sum(line["state"] == "logged out" for line in after) > (3 if check == "a redirect" else 1)


def test_no_file_holds_a_reply_while_the_run_goes_and_none_is_left_when_it_is_cut_off(tmp_path):
    row, _, bob = two(tmp_path)
    row.start(bob)
    shop, held, run = Portal(), [], list[subprocess.Popen]()

    def looks(n: int) -> None:
        held.extend(f for f in (tmp_path / "pod").rglob("*") if f.is_file() and re.search(rb"<h1>|\"total\"", f.read_bytes()))
        if n == 40:
            os.killpg(run[0].pid, signal.SIGKILL)
    shop.each = looks
    with site(shop.answer, shop.headers) as (origin, _):
        run.append(subprocess.Popen(["bash", "-c", row.command(origin)], start_new_session=True))
        assert run[0].wait(60) == -signal.SIGKILL
    looks(0)
    assert held == [] and len(shop.asked) >= 40
    whole = Portal()
    whole.each = looks
    subprocess.run(["rm", "-rf", str(tmp_path / "pod" / "recon")], check=True)
    with site(whole.answer, whole.headers) as (origin, _):
        subprocess.run(["bash", "-c", row.command(origin)], check=True, timeout=60)
    assert held == [] and row.table()


def test_only_requests_that_differ_in_a_number_are_two_of_a_kind(tmp_path):
    """Four pages under one path are four kinds; a number in the path, or in one value of the query, makes one."""
    row = Row(tmp_path, "alice", "bob")
    alice, bob = row.signs_in("alice"), row.signs_in("bob")
    row.lists(alice, "GET /account link 200", *(f"GET /manage/{x} link 200" for x in ("orders", "users", "stock", "export")),
              *(f"GET /api/v1/orders/{n} link 200" for n in (4, 5, 6, 7)), "GET /file?id=a41&as=pdf link 200")
    row.lists(bob, "GET /account link 200", "GET /file?id=b77&as=pdf link 200", "GET /api/v1/orders/9 link 200")
    row.start(bob)
    order = [line.split("\t") for line in row.written("order.tsv").splitlines()[1:]]
    asked = {(line[7:12][1] + (f"?{line[9]}" if line[9] else ""), line[10]) for line in order}
    assert asked == {*((f"/manage/{x}", f"/manage/{x}") for x in ("orders", "users", "stock", "export")),
                     ("/api/v1/orders/4", "/api/v1/orders/*"), ("/api/v1/orders/7", "/api/v1/orders/*"),
                     ("/api/v1/orders/9", "/api/v1/orders/*"), ("/file?id=a41&as=pdf", "/file?id=*&as=pdf"),
                     ("/file?id=b77&as=pdf", "/file?id=*&as=pdf")}


# ---------------------------------------------------------------------------------------- the judgement, against a model

TEXTS = ("Order 7", "to Elm street", "3 items", "12", "Shop", "guest", "No such page", "x < y", "a > b")
Reply = tuple[int, str]                  # a status and a body


def cut(body: str) -> set[str]:
    """The pieces of a body: cut at each tag, line end and comma, blanks aside."""
    return {" ".join(p.split()) for p in re.split(r"<[A-Za-z/!?][^<>]*>|[\r\n,]", body)} - {""}


def word_of(first: Reply, second: Reply, gone: Reply, reply: Reply, asker_gone: Reply, nobody: Reply | None) -> str:
    """The word for the asker's `reply`; `gone`, `asker_gone`: what owner and asker get for no page; `nobody`:
    nobody's reply."""
    record = (cut(first[1]) & cut(second[1])) - cut(gone[1])
    if first[0] != second[0] or first[0] // 100 != 2 or (gone[0] == first[0] and not record):
        return "not probed: owner refused"
    if record and record <= cut(reply[1]):
        return "anybody's" if nobody is None or record <= cut(nobody[1]) else "owner's"
    if reply[0] != first[0] or (asker_gone[0] == reply[0] and cut(reply[1]) <= cut(asker_gone[1])):
        return "refused"
    return "differs"


def written_body(rng: random.Random, texts: Iterable[str]) -> str:
    """`texts` as a page or a script's reply may hold them: between tags, on lines of their own or after commas."""
    return "".join(rng.choice(("<p class='a, b'>{}</p>", "{}\r\n", "{},", "\t{}\n", "<td\n id=1>{}<br/>")).format(t) for t in texts)


def test_the_words_are_those_of_the_design_for_any_replies(tmp_path):
    rng = random.Random(63)
    mark, order, stream, wanted = "000000000000000063", [], [], []

    def said(cls: str, n: int, who: int, reply: Reply) -> None:
        stream.append(f"{reply[1]}\n{mark} {cls} {n} {who} {reply[0]} {len(reply[1])} 0\n")

    def reply(*of: Iterable[str]) -> Reply:
        texts = [t for some in of for t in some]
        return rng.choice((200, 200, 200, 404)), written_body(rng, rng.sample(texts, rng.randint(0, len(texts))))
    cases = 1500
    gones = [[reply(TEXTS[4:7]) for _ in range(3)] for _ in range(cases)]
    for n, gone in enumerate(gones):
        for who, page in enumerate(gone):
            said("gone", n, who, page)
    owns = []
    for _ in range(cases):
        texts = rng.sample(TEXTS, rng.randint(0, 5))
        first = (rng.choice((200, 200, 200, 200, 302)), written_body(rng, texts))
        owns.append((texts, first, (first[0] if rng.random() < .9 else 500, written_body(rng, [t for t in texts if rng.random() < .9]))))
    for at in (1, 2):
        for n, own in enumerate(owns):
            said("own", n, 1, own[at])
    for n, ((texts, first, second), gone) in enumerate(zip(owns, gones, strict=True)):
        nobody, other = (rng.choice(((first[0], written_body(rng, texts)), reply(texts), reply(TEXTS), gone[who])) for who in (0, 2))
        for who, got in ((0, nobody), (2, other)):
            said("asked", n, who, got)
            order.append("\t".join((str(n), str(n), "1", str(who), "", "h", "http://h", "GET", f"/{n}", "", "/*", "a", "nob"[who:])))
            wanted.append(word_of(first, second, gone[1], got, gone[who], None if who == 0 else nobody))
    stream += [f"\n{mark} check 0 {who} 200 0 0\n" for who in (1, 2)]
    (tmp_path / "order.tsv").write_text("\n".join([mark, *order]) + "\n")
    blanks = r"tr -s '\0\t\r ' ' '"
    out = subprocess.run(["bash", "-c", f"{blanks} | jq -rRn --rawfile order {tmp_path}/order.tsv -f {PROGRAMS['app_access']}"],
                         input="".join(stream).encode(), check=True, capture_output=True, timeout=60).stdout.decode()
    got = [line.split("\t")[COLUMNS.index("state")] for line in out.splitlines()[1:]]
    assert got == wanted
    assert all(n > 40 for n in Counter(wanted).values()) and len(Counter(wanted)) == 5, Counter(wanted)


def test_a_reply_that_was_cut_or_never_came_is_not_judged(tmp_path):
    """A mark a target writes ends no reply, the run's own being told to nobody; what an account reads is said by
    its own pages."""
    mark = "000000000000000063"
    ends = lambda cls, n, who, status=200, code=0: f"\n{mark} {cls} {n} {who} {status} 9 {code}\n"
    stream = [*("record" + ends("own", n, 1) for _ in range(2) for n in (1, 2, 3, 4)),
              "record" + ends("asked", 1, 2, code=63), ends("asked", 2, 2, 0, 28).replace(" 0 9 ", " 000 9 "),
              "\n000000000000000000 asked 3 2 200 9 0\nrecord" + ends("asked", 3, 2), ends("check", 0, 1), ends("check", 0, 2)]
    order = [f"{n}\t0\t1\t2\t\th\thttp://h\tGET\t/{n}\t\t/*\ta\tb" for n in (1, 2, 3, 4)]
    (tmp_path / "order.tsv").write_text("\n".join([mark, *order]) + "\n")

    def words(text: str) -> list[str]:
        out = subprocess.run(["jq", "-rRn", "--rawfile", "order", str(tmp_path / "order.tsv"), "-f", str(PROGRAMS["app_access"])],
                             input=text, check=True, capture_output=True, text=True, timeout=60).stdout
        return [line.split("\t")[8] for line in out.splitlines()[1:]]
    assert words("".join(stream)) == ["not probed: over the bound", "not probed: no reply", "owner's", "not probed: no reply"]
    unproven = words("".join(stream[:-1]))
    assert unproven == ["logged out", "logged out", "owner's", "not probed: no reply"], "no page showed the asker signed in"
