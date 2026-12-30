"""A peer that has stopped answering."""
import socket
import threading
from collections.abc import Iterator
from contextlib import contextmanager


@contextmanager
def hung_peer() -> Iterator[int]:
    """The port of a loopback listener that accepts every connection, reads nothing and answers nothing until the
    block ends."""
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(32)
    held: list[socket.socket] = []

    def accept() -> None:
        while True:
            try:
                conn, _ = server.accept()
            except OSError:
                return
            held.append(conn)

    threading.Thread(target=accept, daemon=True).start()
    try:
        yield server.getsockname()[1]
    finally:
        server.close()
        for conn in held:
            conn.close()
