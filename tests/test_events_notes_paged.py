"""The Intel notes' pages through the web API (ADR-0034): a page of notes is the one `?before=` asks, and a poll of it
that holds the answered version gets 204."""

from fixtures.web import ENG, command, seeded_client

from magi.state import EventStore
from magi.state.queries import note_lines
from magi.web.tabs import intel as I


def test_the_api_serves_the_notes_page_before_asks_and_its_poll_names_it(tmp_path):
    c, _root, d = seeded_client(tmp_path, browser=True)
    for i in range(30):
        assert command(c, "note", text=f"note {i}").json()["ok"] is True
    first = c.get(f"{ENG}/tabs/intel", params={"sub": "notes"}).json()
    total = first["counts"]["notes"]
    assert len(first["notes"]) == I.NOTES_PAGE and total > I.NOTES_PAGE
    assert [n["text"] for n in first["notes"][:2]] == ["operator: note 29", "operator: note 28"]
    before = first["notes"][-1]["seq"]
    second = c.get(f"{ENG}/tabs/intel", params={"sub": "notes", "before": str(before)}).json()
    assert second["counts"]["notes"] == total and second["notes"][0]["seq"] < before
    with EventStore(d) as s:
        whole = [n.text for n in reversed(note_lines(s))]
    assert [n["text"] for n in first["notes"] + second["notes"]] == whole
    frag = c.get(f"{ENG}/frags/notes", params={"before": str(before), "v": first["version"]})
    assert frag.status_code == 200 and frag.json()["notes"] == second["notes"]
    assert c.get(f"{ENG}/frags/notes", params={"before": str(before), "v": second["version"]}).status_code == 204
