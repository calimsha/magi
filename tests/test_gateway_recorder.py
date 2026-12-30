"""The recorder of a pod's gateway (`docker/gateway/recorder.py`) spoken to as Squid does, over ICAP, and the
keeper's word on what is missing (docs/architecture/operator.md, "The web history"). The two beside a real Squid are
tried by `tests/integration/gateway/try.sh`."""
import asyncio
import contextlib
import hashlib
import json
import os
import stat
import threading

import pytest
from fixtures.gateway_keeper import keeper, recorder

from magi.commands import lifecycle as LC
from magi.mcp.refusal import ToolRefused
from magi.mcp.tools_console import confined

ASK = b"GET https://shop.acme.test/orders?id=7 HTTP/1.1\r\nHost: shop.acme.test\r\nCookie: sid=abc\r\n\r\n"
JSON = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nSet-Cookie: sid=NEW; HttpOnly\r\n\r\n"
IMAGE = b"HTTP/1.1 200 OK\r\nContent-Type: image/png\r\n\r\n"


def icap(ident: str, *, ask: bytes = ASK, answer: bytes | None = None, body: tuple[bytes, ...] | None = None, backed: bool = True) -> bytes:
    """What Squid sends of a request, or of its `answer`, with the chunks of its `body`; `backed`: it holds that body
    whole."""
    heads, places = [ask], ["req-hdr=0"]
    if answer is not None:
        places.append(f"res-hdr={len(ask)}")
        heads.append(answer)
    kind = "res" if answer is not None else "req"
    places.append(f"{'null' if body is None else kind}-body={sum(map(len, heads))}")
    lines = [f"{'REQMOD' if answer is None else 'RESPMOD'} icap://127.0.0.1:1344/x ICAP/1.0", "Host: 127.0.0.1:1344", f"X-Id: {ident}",
             f"Encapsulated: {', '.join(places)}", *(["Allow: 204, trailers"] if backed else [])]
    sent = b"" if body is None else b"".join(b"%x\r\n%s\r\n" % (len(c), c) for c in body) + b"0\r\n\r\n"
    return "\r\n".join(lines).encode() + b"\r\n\r\n" + b"".join(heads) + sent


class Recorder:
    """The recorder of `root`, on a port of its own for the length of a `with`: `says` sends it messages on one
    connection and returns what comes back."""

    def __init__(self, root, monkeypatch, **caps: int) -> None:
        self.root = root
        for name, value in caps.items():
            monkeypatch.setattr(recorder, name, value)
        self.store = recorder.Store(root, disk=caps.get("DISK", recorder.DISK), held=caps.get("HELD", recorder.HELD))
        root.mkdir(mode=0o700, exist_ok=True)

    def says(self, *messages: bytes) -> bytes:
        writing = threading.Thread(target=self.store.run)
        writing.start()

        async def talk() -> bytes:
            async def one(reader, writer):
                with contextlib.suppress(OSError, EOFError):
                    while line := await reader.readline():
                        await recorder.message(line, reader, writer, self.store)
                writer.close()
            async with await asyncio.start_server(one, "127.0.0.1", 0) as server:
                reader, writer = await asyncio.open_connection(*server.sockets[0].getsockname())
                writer.write(b"".join(messages))
                writer.write_eof()
                return await asyncio.wait_for(reader.read(), 10)
        try:
            return asyncio.run(talk())
        finally:
            self.store.jobs.put(None)
            writing.join(10)

    def parts(self, ident: str) -> list[tuple[dict, bytes, bytes]]:
        """The messages of a file: what it says of each, its head and what is kept of its body."""
        raw, out = (self.root / ident.replace("-", "/")).read_bytes(), []
        while raw:
            line, _, raw = raw.partition(b"\n")
            said = json.loads(line)
            out.append((said, raw[:said["head"]], raw[said["head"]:said["head"] + said["kept"]]))
            raw = raw[said["head"] + said["kept"] + 1:]
        return out


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def test_an_exchange_is_kept_as_it_passed_and_goes_on_from_squids_own_copy(tmp_path, monkeypatch):
    r = Recorder(tmp_path / "web", monkeypatch)
    back = r.says(icap("17-3", body=(b"a=1", b"&b=2")), icap("17-3", answer=JSON, body=(b'{"id":7}',)))
    assert back.count(b"ICAP/1.0 204") == 2 and b"sid=" not in back
    (asked, head, body), (said, answer, got) = r.parts("17-3")
    assert (head, body) == (ASK, b"a=1&b=2") and (answer, got) == (JSON, b'{"id":7}')
    assert (asked["length"], asked["sha256"], asked["whole"]) == (7, sha(b"a=1&b=2"), True)
    assert (said["length"], said["sha256"]) == (8, sha(b'{"id":7}'))


def test_a_body_squid_does_not_hold_whole_is_handed_back_byte_for_byte(tmp_path, monkeypatch):
    r = Recorder(tmp_path / "web", monkeypatch)
    back = r.says(icap("17-3"), icap("17-3", answer=JSON, body=(b"[1,", b"2]"), backed=False))
    head, _, sent = back.partition(b"ICAP/1.0 200 OK\r\n")[2].partition(b"\r\n\r\n")
    assert b"Encapsulated: res-hdr=0, res-body=%d" % len(JSON) in head
    assert sent == JSON + b"3\r\n[1,\r\n2\r\n2]\r\n0\r\n\r\n"
    assert r.parts("17-3")[1][2] == b"[1,2]"


@pytest.mark.parametrize(("answer", "kept"), [(JSON, 10), (IMAGE, 0), (b"HTTP/1.1 200 OK\r\n\r\n", 10)])
def test_text_is_kept_to_its_cap_and_of_the_rest_the_length_and_the_digest_stand(tmp_path, monkeypatch, answer, kept):
    r = Recorder(tmp_path / "web", monkeypatch, BODY=10)
    r.says(icap("17-3"), icap("17-3", answer=answer, body=(b"12345678", b"abcdefgh")))
    said, _, body = r.parts("17-3")[1]
    assert body == b"12345678abcdefgh"[:kept] and (said["length"], said["sha256"]) == (16, sha(b"12345678abcdefgh"))


def test_without_memory_left_a_body_is_not_kept_and_the_next_one_is(tmp_path, monkeypatch):
    r = Recorder(tmp_path / "web", monkeypatch, HELD=10)
    r.says(icap("17-3"), icap("17-3", answer=JSON, body=(b"x" * 11, b"y")))
    assert r.parts("17-3")[1][0]["kept"] == 0 and r.store.held == 0
    r.says(icap("17-4"), icap("17-4", answer=JSON, body=(b"x" * 9,)))
    assert r.parts("17-4")[1][0]["kept"] == 9


def test_an_answer_cut_short_is_kept_as_far_as_it_came(tmp_path, monkeypatch):
    r = Recorder(tmp_path / "web", monkeypatch)
    r.says(icap("17-3"), icap("17-3", answer=JSON, body=(b"half", b"rest"))[:-14])
    said, _, body = r.parts("17-3")[1]
    assert body == b"half" and said["whole"] is False


@pytest.mark.parametrize("ident", ["../../x-1", "17", "17-3/../4", ""])
def test_an_id_squid_did_not_make_names_no_file(tmp_path, monkeypatch, ident):
    r = Recorder(tmp_path / "web", monkeypatch)
    r.says(icap(ident))
    assert [p for p in tmp_path.rglob("*") if p.is_file()] == []


def test_the_oldest_exchange_leaves_first_across_starts_and_the_recorder_knows_since_when_it_is_whole(tmp_path, monkeypatch):
    web = tmp_path / "web"
    first = Recorder(web, monkeypatch, DISK=3 * recorder.BLOCK)
    first.says(*(icap(f"9-{n}") for n in (8, 9, 10)))
    for n in (8, 9, 10):
        os.utime(web / "9" / str(n), (n, n))
    again = Recorder(web, monkeypatch, DISK=3 * recorder.BLOCK)
    again.says(icap("17-1"))
    assert sorted(str(p.relative_to(web)) for p in web.rglob("*") if p.is_file()) == ["17/1", "9/10", "9/9"]
    assert again.store.since == 9.0 and first.store.since == 0.0


def test_asked_whether_it_answers_the_recorder_says_since_when_nothing_had_to_leave(tmp_path, monkeypatch):
    r = Recorder(tmp_path / "web", monkeypatch)
    r.store.since = 9.0
    assert b"X-Since: 9.000\r\n" in r.says(b"OPTIONS icap://127.0.0.1/request ICAP/1.0\r\n\r\n")


@pytest.mark.security
def test_c4_an_exchange_is_a_file_of_its_owner_alone_that_the_planner_cannot_read_and_a_purge_removes(tmp_path, monkeypatch):
    out = tmp_path / "gateway" / "out"
    out.mkdir(parents=True)
    old = os.umask(0)
    try:
        Recorder(out / "web", monkeypatch).says(icap("17-3"))
    finally:
        os.umask(old)
    assert [stat.S_IMODE(p.stat().st_mode) for p in (out / "web", out / "web/17", out / "web/17/3")] == [0o700, 0o700, 0o600]
    for path in ("gateway/out/web/17/3", "gateway", "gateway/kept/17-3"):
        with pytest.raises(ToolRefused, match="web_history"):
            confined(tmp_path, path)
    assert "gateway" in LC.EVIDENCE_DIRS


# --- the keeper's word

def row(n: int, **changed) -> dict:
    return {"id": f"17-{n}", "t": 100.0 + n, "status": 200, "how": "bump", **changed}


def test_a_line_has_its_exchange_once_its_request_and_its_answer_are_there(tmp_path, monkeypatch):
    r = Recorder(tmp_path / "web", monkeypatch)
    r.says(icap("17-1", body=(b"a=1",)), icap("17-1", answer=JSON, body=(b"{}",)), icap("17-2", body=(b"a=1",)))

    def kept(n, **changed):
        return keeper.exchange_kept(r.root / "17" / str(n), row(n, **changed))
    assert kept(1) and not kept(2) and not kept(3)
    assert kept(2, status=503)          # Squid's own answer, for a server it did not reach


def test_the_history_counts_what_is_missing_until_the_oldest_left_is_younger():
    h = keeper.History(since=50.0)
    h.miss(70.0)
    h.miss(60.0)
    h.start(0.0)
    assert (h.since, h.missed, h.first, h.last) == (50.0, 2, 60.0, 70.0)
    h.start(71.0)
    assert (h.since, h.missed, h.first, h.last) == (71.0, 0, 0.0, 0.0)
