"""web/urls.py: the websocket URL builders quote every part, and an engagement or a container is read back from a
request path for the audit line."""
from magi.web.urls import engagement_of, engagement_ws, terminal_of, terminal_ws


def test_a_built_engagement_url_keeps_each_part_one_segment_or_value():
    assert engagement_ws("labs", "box1", "terminal") == "/ws/labs/box1/terminal"
    assert engagement_ws("labs", "a b/c", "terminal") == "/ws/labs/a%20b%2Fc/terminal"
    assert engagement_ws("labs", "box1@20261009T000000Z", "a/b?c#d") == "/ws/labs/box1@20261009T000000Z/a%2Fb%3Fc%23d"
    assert terminal_ws("exegol-box1") == "/ws/term/exegol-box1"
    assert terminal_ws("a b/c?d") == "/ws/term/a%20b%2Fc%3Fd"


def test_a_built_url_reads_back_to_its_engagement():
    assert engagement_of("/api/e/labs/box1/commands/start") == "labs/box1"
    assert engagement_of("/api/e/labs/box1") == "labs/box1"
    assert engagement_of(engagement_ws("labs", "box1", "terminal")) == "labs/box1"
    assert engagement_of("/api/e/labs") is None and engagement_of("/api/audit") is None and engagement_of("/healthz") is None


def test_the_terminal_socket_url_reads_back_to_its_container():
    assert terminal_of("/ws/term/exegol-box1") == "exegol-box1"
    assert terminal_of("/ws/labs/box1/terminal") is None and terminal_of("/ws/term/") is None
    assert engagement_of(terminal_ws("exegol-box1")) is None
