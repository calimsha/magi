"""The third-party APIs magi-core asks itself, as a handler of the test's. No network."""
import httpx


def api(monkeypatch, handler) -> list[httpx.Request]:
    """Every request the fetchers' own client sends goes to `handler`; the list holds the requests it saw."""
    seen: list[httpx.Request] = []

    def answer(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return handler(request)
    mock = httpx.MockTransport(answer)
    monkeypatch.setattr(httpx.HTTPTransport, "handle_request", lambda self, request: mock.handle_request(request))
    return seen
