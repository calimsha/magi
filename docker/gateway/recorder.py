#!/usr/bin/env python3
"""The recorder of a pod's gateway: keeps the request and the answer of what Squid opened, a file each exchange
(`<out>/web/<start>/<n>`, after the id of its line in web.log). The keeper runs it while the rules say `bump`, as the
owner of the mount. Squid hands it each message over ICAP and does without it when it does not answer (`bypass=on`).

One thread reads and hands back, another writes the files: a message never waits for the disk. What the writer cannot
follow is dropped, and the keeper, which looks for the file of each line, says so."""
import asyncio
import contextlib
import hashlib
import json
import os
import queue
import re
import signal
import sys
import threading
import time
from pathlib import Path

PORT = 1344
BODY, HELD, DISK = 1_000_000, 128_000_000, 5_000_000_000    # bytes kept of a body, in memory, on the disk
HEAD_LINES = 200
NUMBER = 40                                                  # the bits of Squid's number in a file's key
BLOCK = 4096                                                 # what a file takes of the disk is counted in these
TEXT = re.compile(
    rb"text/|[\w.+/-]*\b(json|ndjson|xml|javascript|ecmascript|x-www-form-urlencoded|form-data|graphql|yaml)\b",
    re.IGNORECASE)
ID = re.compile(r"\d+-\d+")


def is_text(head):
    """Whether a message of this head bears text: by its type, or for want of one."""
    kind = re.search(rb"^content-type:[ \t]*([^\r\n]*)", head, re.IGNORECASE | re.MULTILINE)
    return kind is None or bool(TEXT.match(kind[1]))


def key_of(start, n):
    """An id as one number: a million files are counted, and each costs what its key does."""
    return int(start) << NUMBER | int(n)


def disk_bytes(size):
    return -(-size // BLOCK) * BLOCK


class Store:
    """The files, the oldest of which leave once they fill `disk` bytes. `put` is called by the reading thread, the
    rest by the writing one."""

    def __init__(self, root, disk=DISK, held=HELD):
        self.root, self.disk, self.most = Path(root), disk, held
        self.held = 0                           # the bytes of bodies in memory, being read or waiting for the disk
        self.lock = threading.Lock()
        self.jobs = queue.SimpleQueue()
        self.kept, self.size = {}, 0            # the bytes on the disk by key, in the order they came, and of all
        self.since = 0.0                        # the time of the oldest exchange left, once one had to leave

    def room(self, size):
        """Takes `size` bytes of the memory, unless it is spent."""
        with self.lock:
            if self.held + size > self.most:
                return False
            self.held += size
            return True

    def give_back(self, size):
        with self.lock:
            self.held -= size

    def put(self, ident, first, parts, size):
        """Writes `parts`: the request, `first` of its file, or the answer after it."""
        self.jobs.put((ident, first, parts, size))

    def count(self, key, size):
        """Counts file `key`, of `size` bytes now, and lets the oldest leave while there is too much."""
        self.size += disk_bytes(size) - self.kept.get(key, 0)
        self.kept[key] = disk_bytes(size)
        while self.size > self.disk and len(self.kept) > 1:
            self.drop(next(iter(self.kept)))
            with contextlib.suppress(OSError):
                self.since = self.file(next(iter(self.kept))).stat().st_mtime

    def drop(self, key):
        self.size -= self.kept.pop(key, 0)
        self.file(key).unlink(missing_ok=True)

    def file(self, key):
        return self.root / str(key >> NUMBER) / str(key & (1 << NUMBER) - 1)

    def find(self):
        """Counts what an earlier recorder left."""
        for home in sorted((p for p in self.root.iterdir() if p.name.isdigit()), key=lambda p: int(p.name)):
            with os.scandir(home) as files:
                for n, size in sorted((int(f.name), f.stat().st_size) for f in files if f.name.isdigit()):
                    self.count(key_of(home.name, n), size)
            with contextlib.suppress(OSError):
                home.rmdir()                    # an empty one

    def write(self, ident, first, parts):
        key = key_of(*ident.split("-"))
        file = self.file(key)
        if first:
            file.parent.mkdir(mode=0o700, exist_ok=True)
        # an answer whose request was not kept is not kept either: its line has no file, and is said to have none
        with contextlib.suppress(FileNotFoundError):
            try:
                with open(os.open(file, os.O_WRONLY | os.O_APPEND | (os.O_CREAT if first else 0), 0o600), "ab") as f:
                    f.writelines(parts)
                    size = f.tell()
            except FileNotFoundError:
                raise
            except OSError:                     # a full disk: a file cut off would not be read back
                self.drop(key)
                raise
            self.count(key, size)

    def run(self):
        """Writes until `None` is put."""
        self.find()
        while job := self.jobs.get():
            ident, first, parts, size = job
            try:
                self.write(ident, first, parts)
            except OSError as e:
                print("not kept:", ident, repr(e), file=sys.stderr, flush=True)
            self.give_back(size)


class Body:
    """A body as it passes: its length and sha256 whole, and its first bytes where they are to be kept."""

    def __init__(self, store, text):
        self.store, self.text = store, text
        self.length, self.digest, self.kept, self.size = 0, hashlib.sha256(), [], 0

    def add(self, data):
        self.length += len(data)
        self.digest.update(data)
        # what is kept is the start of the body without a hole
        part = data[:BODY - self.size] if self.text and self.size == self.length - len(data) else b""
        if part and self.store.room(len(part)):
            self.kept.append(part)
            self.size += len(part)


def entry(body, head, whole, now):
    """What a file says of a message before its bytes: how long its head is, how much of its body is kept, and the
    length and sha256 of the body as far as it came (`whole`: to its end)."""
    return json.dumps({"t": now, "head": len(head), "kept": body.size, "length": body.length,
                       "sha256": body.digest.hexdigest(), "whole": whole}).encode() + b"\n"


async def chunks(reader):
    """The chunks of an ICAP body as Squid sends them, `(size line, data and its line end)`, to its last."""
    while True:
        line = await reader.readline()
        size = int(line.partition(b";")[0], 16)
        if not size:
            while (await reader.readline()).strip():        # a trailer
                pass
            return
        yield line, await reader.readexactly(size + 2)


async def message(line, reader, writer, store):
    """One ICAP request. Squid says `Allow: 204` of a body it holds whole itself and goes on with its own copy at the
    word 204; any other is handed back as it comes, so an answer without an end reaches the pod as it is sent."""
    fields = {}
    for _ in range(HEAD_LINES):
        if not (row := (await reader.readline()).strip()):
            break
        name, _, value = row.decode("latin-1").partition(":")
        fields[name.lower()] = value.strip()
    method, now = line.split(b" ", 1)[0], time.time()
    if method == b"OPTIONS":
        writer.write(b'ICAP/1.0 200 OK\r\nMethods: %s\r\nISTag: "magi"\r\nAllow: 204\r\nMax-Connections: 4096\r\n'
                     b"Options-TTL: 3600\r\nX-Since: %.3f\r\nEncapsulated: null-body=0\r\n\r\n"
                     % (b"REQMOD" if b"/request" in line else b"RESPMOD", store.since))
        return
    places = [(name.strip(), int(at)) for name, at in
              (part.split("=") for part in fields["encapsulated"].split(","))]
    heads = await reader.readexactly(places[-1][1])
    kind = "req-hdr" if method == b"REQMOD" else "res-hdr"
    at = next((n for n, (name, _) in enumerate(places) if name == kind), None)
    start = places[at][1] if at is not None else 0
    head = heads[start:places[at + 1][1]] if at is not None else b""
    has_body, whole = places[-1][0] != "null-body", False
    back = has_body and "204" not in fields.get("allow", "")
    body = Body(store, is_text(head))
    try:
        if back:
            writer.write(b'ICAP/1.0 200 OK\r\nISTag: "magi"\r\nEncapsulated: %s=0, %s=%d\r\n\r\n%s'
                         % (kind.encode(), places[-1][0].encode(), places[-1][1] - start, heads[start:]))
        if has_body:
            async for size, data in chunks(reader):
                if back:
                    writer.write(size + data)
                    await writer.drain()
                body.add(data[:-2])
        whole = True
        writer.write(b"0\r\n\r\n" if back else b'ICAP/1.0 204 No Content\r\nISTag: "magi"\r\n\r\n')
    finally:                                    # a message cut short is kept as far as it came
        first, ident = kind == "req-hdr", fields.get("x-id", "")
        if ID.fullmatch(ident):
            store.put(ident, first, [entry(body, head, whole, time.time() if whole and not first else now), head,
                                     *body.kept, b"\n"], body.size)
        else:
            store.give_back(body.size)


async def main(root, port=PORT):
    """Serves until told to stop, then ends once what it was told is written. An answer still coming is cut after a second:
    a stream may never end."""
    os.umask(0o077)
    store, stop, passing = Store(root), asyncio.Event(), set()
    store.root.mkdir(mode=0o700, exist_ok=True)
    writing = threading.Thread(target=store.run, daemon=True)
    writing.start()

    async def connection(reader, writer):
        with contextlib.suppress(OSError, EOFError, ValueError, KeyError, IndexError):
            while line := await reader.readline():
                passing.add(writer)
                await message(line, reader, writer, store)
                await writer.drain()
                passing.discard(writer)
        passing.discard(writer)
        writer.close()
    asyncio.get_running_loop().add_signal_handler(signal.SIGTERM, stop.set)
    server = await asyncio.start_server(connection, "127.0.0.1", port, limit=1 << 20, backlog=4096)
    await stop.wait()
    server.close()
    with contextlib.suppress(TimeoutError):
        async with asyncio.timeout(1):
            while passing:
                await asyncio.sleep(0.05)
    store.jobs.put(None)
    await asyncio.to_thread(writing.join)


if __name__ == "__main__":
    asyncio.run(main(sys.argv[1]))
