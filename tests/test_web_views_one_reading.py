"""One reading behind a web response: a card's vhosts, the page number a request asks, the run a tab shows beside the
commands it lists, and the one ledger version the Settings tab reads."""
import pytest
from fixtures.heartbeat import live_heartbeat
from fixtures.ledger_seed import mk, seed
from fixtures.raw_ledger import written_elsewhere
from fixtures.web import ENG, seed_engagement, seeded_client

import magi.web.api.settings as settings_api
from magi.commands.paging import page_asked, page_window, whole_number
from magi.config.paths import harness_path
from magi.state import EventStore
from magi.state import rows as RW
from magi.web.context import WebContext
from magi.web.tabs import TabView
from magi.web.viewmodels import targets


def test_a_card_lists_a_vhost_only_under_the_row_that_owns_it(tmp_path):
    """The card's vhosts are the scope's `vhost_of` table inverted: normalised names, a name only under its first row."""
    s = mk(tmp_path)
    seed(s, "10.0.0.5")
    s.apply({"kind": "scope.add", "section": "in", "entry_kind": "host", "value": "Shared.Corp.", "vhost_of": "10.0.0.5",
             "source": "new-host"})
    assert {x["si"]: x["vhosts"] for x in targets(s.state, {}, {}, [], {"alive": False, "workers": []}, kept_back={})} == {
        "10.0.0.5": ["shared.corp"]}
    scope = [{"section": "in", "value": "a.corp", "vhost_of": "r1"}, {"section": "in", "value": "A.corp.", "vhost_of": "r2"},
             {"section": "out", "value": "b.corp", "vhost_of": "r2"}, {"section": "in", "value": "c.corp", "vhost_of": "r1"}]
    assert RW.vhosts_by_row({"scope": scope}) == {"r1": ["a.corp", "c.corp"]}


def test_a_page_is_read_as_the_web_reads_every_number():
    assert [page_asked(r) for r in ("3", " 4 ", "٣", "²", "x", "", None, "0", "-2")] == [3, 4, 1, 1, 1, 1, 1, 1, 1]
    assert page_asked("9" * 30) == 999999999 and whole_number("0") == 0 and whole_number("1.5") is None
    assert page_window(95, page_asked("99"), 10) == (10, 10) and page_window(0, 5, 10) == (1, 1)


def test_a_tab_lists_its_commands_from_the_run_it_shows(tmp_path):
    """A run that starts between the two reads must not make the tab offer Stop while it shows no run."""
    root, d = seed_engagement(tmp_path)
    ctx = WebContext(root, harness_path())
    with ctx.reading("labs", "box1") as st:
        v = TabView(ctx, "labs", "box1", d, st)
        shown = v.co["alive"]
        live_heartbeat(d, "running", running=("10.0.0.5",))
        a, _pod = v.actions(slugs=("stop",), pod=False)
    assert shown is False and a["stop"]["available"] is False
    with ctx.reading("labs", "box1") as st:
        v = TabView(ctx, "labs", "box1", d, st)
        assert v.co["alive"] is True and v.actions(slugs=("stop",), pod=False)[0]["stop"]["available"] is True


def test_a_context_that_may_run_a_command_refuses_a_pages_read_of_the_run(tmp_path):
    """A command is judged on the run as it stands when it runs, never on a page's earlier read."""
    root, d = seed_engagement(tmp_path)
    ctx = WebContext(root, harness_path())
    with pytest.raises(ValueError):
        ctx.cmd_ctx(None, "labs", "box1", run=ctx.runs.read(d))


def test_the_settings_tab_reads_one_version_of_the_ledger_written_meanwhile(tmp_path, monkeypatch):
    """Another process writes the ledger while the tab is built: the whole tab reads the version it began with."""
    c, _root, d = seeded_client(tmp_path)
    page, seen = settings_api.settings_tab.page_model, []

    def moved(v: TabView) -> dict:
        head = v.st.head()
        written_elsewhere(d, {"kind": "journal", "category": "operator", "text": "meanwhile"})
        out = page(v)
        seen.append((head, v.st.head(), v.state["last_seq"]))
        return out
    monkeypatch.setattr(settings_api.settings_tab, "page_model", moved)
    with c:
        assert c.get(f"{ENG}/settings").status_code == 200
    [(head, after, last)] = seen
    assert after == head and last == head[1]
    with EventStore(d) as s:
        assert s.head()[1] == head[1] + 1
