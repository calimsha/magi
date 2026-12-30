"""The audit trail follows its engagements: archive moves an engagement's lines into the archive's `audit.jsonl`,
restore brings them back, delete removes them, the sweep files what was left behind, and no append is lost."""
import fcntl
import json
import os
import re
import threading

import pytest
from fixtures.audit import audit_lines, long_trail
from fixtures.engyaml import new_engagement
from fixtures.fake_docker import FakeDocker
from fixtures.perms import mode_of
from fixtures.web import signed_in
from typer.testing import CliRunner

from magi.cli.main import app
from magi.commands import audit as AU
from magi.commands import lifecycle as LC
from magi.redaction import REDACTED_SECRET

NO_POD = {"cfg": {"pods": {}}, "docker_client": lambda: None}


def _root(tmp_path, *slugs: str):
    """An engagements root with the labs `slugs`, none of which has run."""
    root = tmp_path / "engagements"
    for s in slugs:
        new_engagement(root / "labs" / s, s, "lab")
    return root


def _archived(root, slug: str, stamp: str):
    """An archive `labs/<slug>@<stamp>`, scaffolded in place."""
    return new_engagement(root / "_archive" / "labs" / f"{slug}@{stamp}", slug, "lab")


def _line(i: int, action: str, engagement: str | None, outcome: str = "ok") -> dict:
    return {"ts": f"2026-10-09T00:00:{i:02d}Z", "action": action, "detail": f"d{i}", "engagement": engagement,
            "outcome": outcome}


def _trail(path) -> list[str]:
    """A trail file's lines as written."""
    return path.read_text().splitlines()


# Slugs the secret detector reads as md5-shaped hashes: `entry` stores each engagement's name as the same mark.
HASH_SLUG, OTHER_HASH = "d41d8cd98f00b204e9800998ecf8427e", "9e107d9d372bb6826bd81d3542a419d6"


def _entry(root, i: int, action: str, engagement: str) -> dict:
    """A line as `entry` builds it for `root`, detail `d<i>`."""
    return AU.entry(action, f"d{i}", root=root, method="CLI", path=None, engagement=engagement, status=None, outcome="ok",
                    client=None, ua="magi (test)", authed=True)


def test_archive_moves_exactly_the_engagements_lines_and_restore_brings_them_back(tmp_path):
    """A line older than the `engagement` field names its engagement by its detail. Both files are 0600, and lines
    that are not the engagement's keep their order, a torn one included."""
    root = _root(tmp_path, "box1", "other")
    for rec in (_line(1, "login", None), _line(2, "cmd.steer", "labs/box1"), _line(3, "cmd.steer", "labs/other"),
                {"ts": "2026-10-09T00:00:04Z", "action": "coordinator.start", "detail": "labs/box1 mode=run"},
                _line(5, "cmd.archive", "labs/box1"), _line(6, "cmd.restore", "labs/box1"),
                _line(7, "cmd.archive", "labs/box1", "refused"), _line(8, "runner.update", None)):
        AU.write(root, rec)
    with (root / AU.AUDIT_FILE).open("a") as fh:
        fh.write("{torn\n")
    before = _trail(root / AU.AUDIT_FILE)
    arc, note = LC.archive(root, "labs", "box1", **NO_POD)
    moved = _trail(arc / AU.ENGAGEMENT_TRAIL)
    assert moved == [before[i] for i in (1, 3, 5, 6)] and re.findall(r"\d+", note) == ["4"]
    assert _trail(root / AU.AUDIT_FILE) == [before[i] for i in (0, 2, 4, 7, 8)]
    assert mode_of(root / AU.AUDIT_FILE) == mode_of(arc / AU.ENGAGEMENT_TRAIL) == 0o600
    AU.write(root, _line(9, "cmd.archive", "labs/box1"))                  # the archive's own line, written after the move
    assert AU.sweep(root) == AU.Swept(0, 0)
    kept = _trail(root / AU.AUDIT_FILE)
    AU.write(root, _line(10, f"POST /api/e/labs/{arc.name}/commands/note", f"labs/{arc.name}", "refused"))   # on the archive's path
    d, note = LC.restore(root, "labs", arc.name)
    assert re.findall(r"\d+", note) == ["4", "1"] and not (d / AU.ENGAGEMENT_TRAIL).exists()
    assert _trail(root / AU.AUDIT_FILE) == kept + moved and AU.sweep(root) == AU.Swept(0, 0)
    box = AU.read_page(root / AU.AUDIT_FILE, engagement="labs/box1")
    assert [r["detail"] for r in box.rows] == ["d9", "d7", "d6", "d5", "labs/box1 mode=run", "d2"]


def test_delete_removes_the_engagements_lines_and_its_audit_line_counts_them(tmp_path):
    """An earlier deletion's line stays. Deleting an archive also counts and removes its lines in the root's trail."""
    root = _root(tmp_path, "box1", "other")
    for rec in (_line(1, "cmd.steer", "labs/box1"), _line(2, "cmd.archive", "labs/box1"), _line(3, "login", None),
                _line(4, "cmd.delete", "labs/box1"), _line(5, "cmd.steer", "labs/other")):
        AU.write(root, rec)
    c = signed_in(root, docker_client=FakeDocker())
    r = c.post("/api/e/labs/box1/commands/delete", json={"confirm": "box1", "remove_pod": False})
    assert r.json()["ok"] is True and not (root / "labs" / "box1").exists()
    (line,) = audit_lines(root, "cmd.delete")[1:]
    assert line["engagement"] == "labs/box1" and "; 2 audit line(s) deleted" in line["detail"]
    assert [x["detail"] for x in audit_lines(root) if x["engagement"] == "labs/box1"] == ["d4", line["detail"]]
    assert AU.sweep(root) == AU.Swept(0, 0)
    assert c.post("/api/e/labs/other/commands/archive", json={"confirm": "yes"}).json()["ok"] is True
    (arc,) = (root / "_archive" / "labs").iterdir()
    assert _trail(arc / AU.ENGAGEMENT_TRAIL) == [json.dumps(_line(5, "cmd.steer", "labs/other"))]
    r = c.post("/api/commands/delete-archived", json={"name": f"labs/{arc.name}", "confirm": "other"})
    assert r.json()["ok"] is True and not arc.exists()
    (line,) = audit_lines(root, "cmd.delete-archived")
    assert "; 2 audit line(s) deleted" in line["detail"] and not audit_lines(root, "cmd.archive")
    assert [x["detail"] for x in audit_lines(root) if x["engagement"] is None] == ["d3"]
    assert AU.sweep(root) == AU.Swept(0, 0)


def test_sweep_moves_archived_lines_drops_orphans_and_is_idempotent(tmp_path, monkeypatch):
    """A live engagement's lines stay even when an archive has its name, and so do unscoped, deletion and torn
    lines."""
    root = _root(tmp_path, "box1")
    monkeypatch.setenv("MAGI_ENGAGEMENTS_ROOT", str(root))
    _archived(root, "box1", "20261001T000000Z")
    older, newer = _archived(root, "old", "20261001T000000Z"), _archived(root, "old", "20261002T000000Z")
    for rec in (_line(1, "cmd.steer", "labs/box1"), _line(2, "cmd.steer", "labs/old"),
                _line(3, "POST /api/e/labs/old@20261001T000000Z/commands/note", "labs/old@20261001T000000Z", "refused"),
                _line(4, "cmd.steer", "labs/gone"), {"ts": "2026-10-09T00:00:05Z", "action": "steer", "detail": "labs/gone: x"},
                _line(6, "login", None), _line(7, "cmd.archive", "labs/old"), _line(8, "cmd.delete", "labs/gone"),
                _line(9, "cmd.delete-archived", "labs/gone@20261003T000000Z"), _line(10, "cmd.archive", "labs/gone")):
        AU.write(root, rec)
    with (root / AU.AUDIT_FILE).open("a") as fh:
        fh.write("{torn\n")
    before = _trail(root / AU.AUDIT_FILE)
    assert CliRunner().invoke(app, ["audit", "sweep"]).exit_code == 2                       # it asks a confirmation
    (asked,) = _trail(root / AU.AUDIT_FILE)[len(before):]
    res = CliRunner().invoke(app, ["audit", "sweep", "--yes"])
    assert res.exit_code == 0 and re.findall(r"\d+", res.output) == ["2", "3"]
    assert _trail(newer / AU.ENGAGEMENT_TRAIL) == [before[1]] and _trail(older / AU.ENGAGEMENT_TRAIL) == [before[2]]
    swept = _trail(root / AU.AUDIT_FILE)
    assert swept[:-1] == [*(before[i] for i in (0, 5, 6, 7, 8, 10)), asked]
    line = json.loads(swept[-1])
    assert (line["action"], line["engagement"], line["method"]) == ("cmd.audit-sweep", None, "CLI")
    assert res.output.strip() in line["detail"]
    res = CliRunner().invoke(app, ["audit", "sweep", "--yes"])
    assert res.exit_code == 0 and re.findall(r"\d+", res.output) == ["0", "0"]
    again = _trail(root / AU.AUDIT_FILE)
    assert again[:-1] == swept and "0 line(s) moved into their archives, 0 " in json.loads(again[-1])["detail"]
    assert _trail(newer / AU.ENGAGEMENT_TRAIL) == [before[1]] and _trail(older / AU.ENGAGEMENT_TRAIL) == [before[2]]
    assert CliRunner().invoke(app, ["audit", "sweep", "--yes", "--root", str(tmp_path / "nope")]).exit_code == 2


def test_the_lines_of_an_engagement_whose_name_is_stored_redacted_follow_it_through_archive_and_restore(tmp_path):
    """The secret detector reads such a slug as a hash, so every line `entry` builds stores the name redacted."""
    name = f"labs/{HASH_SLUG}"
    root = _root(tmp_path, HASH_SLUG, "other")
    for rec in (_entry(root, 1, "cmd.steer", name), _entry(root, 2, "cmd.steer", "labs/other")):
        AU.write(root, rec)
    before = _trail(root / AU.AUDIT_FILE)
    assert HASH_SLUG not in before[0]
    assert [r["detail"] for r in AU.read_page(root / AU.AUDIT_FILE, engagement=name).rows] == ["d1"]
    arc, note = LC.archive(root, "labs", HASH_SLUG, **NO_POD)
    assert _trail(arc / AU.ENGAGEMENT_TRAIL) == [before[0]] and note == "; 1 audit line(s) moved"
    assert _trail(root / AU.AUDIT_FILE) == [before[1]] and AU.sweep(root) == AU.Swept(0, 0)
    _d, note = LC.restore(root, "labs", arc.name)
    assert note == "; 1 audit line(s) moved back" and _trail(root / AU.AUDIT_FILE) == [before[1], before[0]]
    assert AU.sweep(root) == AU.Swept(0, 0)


def test_delete_and_sweep_file_the_lines_of_an_engagement_whose_name_is_stored_redacted(tmp_path):
    root = _root(tmp_path, HASH_SLUG, "other")
    for rec in (_entry(root, 1, "cmd.steer", f"labs/{HASH_SLUG}"), _entry(root, 2, "cmd.steer", "labs/other")):
        AU.write(root, rec)
    other = _trail(root / AU.AUDIT_FILE)[1:]
    note = LC.delete(root, "labs", HASH_SLUG, cfg={"pods": {}}, docker_client=lambda: None, remove_pod=False)
    assert note.endswith("; 1 audit line(s) deleted") and _trail(root / AU.AUDIT_FILE) == other
    arc = _archived(root, HASH_SLUG, "20261001T000000Z")
    AU.write(root, _entry(root, 3, "cmd.steer", f"labs/{HASH_SLUG}"))
    filed = _trail(root / AU.AUDIT_FILE)[-1:]
    assert AU.sweep(root) == AU.Swept(1, 0)
    assert _trail(arc / AU.ENGAGEMENT_TRAIL) == filed and _trail(root / AU.AUDIT_FILE) == other


def test_deleting_or_archiving_one_engagement_whose_name_is_redacted_leaves_every_other_ones_lines(tmp_path):
    """The three names are stored as the same mark, so only each line's `engagement_key` tells them apart."""
    names = (f"labs/{HASH_SLUG}", f"labs/{OTHER_HASH}", f"client/{OTHER_HASH}")
    root = _root(tmp_path, HASH_SLUG, OTHER_HASH)
    new_engagement(root / "client" / OTHER_HASH, OTHER_HASH, "client")
    for i, name in enumerate(names):
        AU.write(root, _entry(root, i, "cmd.steer", name))
    lines = _trail(root / AU.AUDIT_FILE)
    assert len({json.loads(ln)["engagement"] for ln in lines}) == 1
    note = LC.delete(root, "labs", HASH_SLUG, cfg={"pods": {}}, docker_client=lambda: None, remove_pod=False)
    assert note.endswith("; 1 audit line(s) deleted") and _trail(root / AU.AUDIT_FILE) == lines[1:]
    assert AU.sweep(root) == AU.Swept(0, 0)
    arc, note = LC.archive(root, "labs", OTHER_HASH, **NO_POD)
    assert note == "; 1 audit line(s) moved" and _trail(arc / AU.ENGAGEMENT_TRAIL) == [lines[1]]
    assert _trail(root / AU.AUDIT_FILE) == [lines[2]] and AU.sweep(root) == AU.Swept(0, 0)
    assert [r["detail"] for r in AU.read_page(root / AU.AUDIT_FILE, engagement=names[2]).rows] == ["d2"]


def test_a_redacted_line_with_no_key_belongs_to_no_engagement_and_stays_in_the_root_trail(tmp_path):
    root = _root(tmp_path, HASH_SLUG, OTHER_HASH)
    AU.write(root, _line(1, "cmd.steer", REDACTED_SECRET))
    AU.write(root, _entry(root, 2, "cmd.steer", f"labs/{OTHER_HASH}"))
    keyless = _trail(root / AU.AUDIT_FILE)[:1]
    note = LC.delete(root, "labs", HASH_SLUG, cfg={"pods": {}}, docker_client=lambda: None, remove_pod=False)
    assert note.endswith("; 0 audit line(s) deleted") and _trail(root / AU.AUDIT_FILE)[:1] == keyless
    _arc, note = LC.archive(root, "labs", OTHER_HASH, **NO_POD)
    assert note == "; 1 audit line(s) moved" and _trail(root / AU.AUDIT_FILE) == keyless
    assert AU.sweep(root) == AU.Swept(0, 0) and _trail(root / AU.AUDIT_FILE) == keyless


def test_a_flagged_archive_name_is_stored_as_the_mark_whole_and_its_line_follows_the_archive_and_its_restore(tmp_path):
    """The mark covers the stamp too; the key is that of the whole archive name."""
    root = _root(tmp_path, "other")
    arc = _archived(root, HASH_SLUG, "20261001T000000Z")
    AU.write(root, _entry(root, 1, "cmd.steer", f"labs/{arc.name}"))
    AU.write(root, _entry(root, 2, "cmd.steer", "labs/other"))
    marked, other = _trail(root / AU.AUDIT_FILE)
    line = json.loads(marked)
    assert line["engagement"] == REDACTED_SECRET and line["engagement_key"] and HASH_SLUG not in marked
    assert "20261001T000000Z" not in marked
    assert AU.sweep(root) == AU.Swept(1, 0)
    assert _trail(arc / AU.ENGAGEMENT_TRAIL) == [marked] and _trail(root / AU.AUDIT_FILE) == [other]
    _d, note = LC.restore(root, "labs", arc.name)
    assert re.findall(r"\d+", note) == ["1", "1"]
    assert _trail(root / AU.AUDIT_FILE) == [other] and AU.sweep(root) == AU.Swept(0, 0)


def test_a_web_new_of_a_flagged_slug_writes_a_keyed_line_that_its_delete_drops(tmp_path):
    """`new` on the web has no engagement in its path, so its line takes the slug as typed, redacted and keyed."""
    root = tmp_path / "engagements"
    root.mkdir()
    c = signed_in(root, docker_client=FakeDocker())
    r = c.post("/api/commands/new", json={"work": "flag-hunt", "owner": "lab", "slug": HASH_SLUG, "scope": "host 10.0.0.5"})
    assert r.json()["ok"] is True
    (created,) = audit_lines(root, "cmd.new")
    assert created["engagement"] == REDACTED_SECRET and created["engagement_key"]
    assert HASH_SLUG not in (root / AU.AUDIT_FILE).read_text() and mode_of(root / AU.KEY_FILE) == 0o600
    r = c.post(f"/api/e/labs/{HASH_SLUG}/commands/delete", json={"confirm": HASH_SLUG, "remove_pod": False})
    assert r.json()["ok"] is True and not (root / "labs" / HASH_SLUG).exists()
    assert not audit_lines(root, "cmd.new")
    (deleted,) = audit_lines(root, "cmd.delete")
    assert "; 1 audit line(s) deleted" in deleted["detail"] and deleted["engagement_key"] == created["engagement_key"]
    assert AU.sweep(root) == AU.Swept(0, 0)


@pytest.mark.parametrize("spoil", ["mode", "link"])
def test_a_root_key_that_is_not_a_private_file_of_this_user_is_unavailable_and_a_sweep_keeps_the_keyed_lines(
        tmp_path, spoil):
    """A bad key file is left as it is and no key is made over it."""
    root = _root(tmp_path, HASH_SLUG)
    AU.write(root, _entry(root, 1, "cmd.steer", f"labs/{HASH_SLUG}"))
    keyed = _trail(root / AU.AUDIT_FILE)
    key = root / AU.KEY_FILE
    text = key.read_text()
    if spoil == "mode":
        key.chmod(0o644)
    else:
        (tmp_path / "elsewhere").write_text(text)
        (tmp_path / "elsewhere").chmod(0o600)
        key.unlink()
        key.symlink_to(tmp_path / "elsewhere")
    line = _entry(root, 2, "cmd.steer", f"labs/{HASH_SLUG}")
    assert line["engagement"] == REDACTED_SECRET and "engagement_key" not in line
    assert AU.sweep(root) == AU.Swept(0, 0) and _trail(root / AU.AUDIT_FILE) == keyed
    assert key.read_text() == text and key.is_symlink() == (spoil == "link")


def test_a_sweep_after_the_root_key_went_missing_and_was_made_anew_keeps_a_live_engagements_keyed_line(tmp_path):
    """The old line's key matches no engagement under the new one; the sweep must not take it for an orphan's."""
    root = _root(tmp_path, HASH_SLUG)
    AU.write(root, _entry(root, 1, "cmd.steer", f"labs/{HASH_SLUG}"))
    keyed = _trail(root / AU.AUDIT_FILE)
    old = (root / AU.KEY_FILE).read_text()
    (root / AU.KEY_FILE).unlink()
    assert AU.sweep(root) == AU.Swept(0, 0) and _trail(root / AU.AUDIT_FILE) == keyed
    assert (root / AU.KEY_FILE).read_text() != old


def test_a_trail_lock_held_past_its_bound_refuses_a_move_and_costs_an_append_its_line_not_its_request(tmp_path, monkeypatch, caplog):
    """The lock is waited for at most `LOCK_WAIT_S`; an append that cannot get it logs the lost line and returns."""
    root = _root(tmp_path, "box1")
    monkeypatch.setattr(AU, "LOCK_WAIT_S", 0.05)
    holder = os.open(root / AU.LOCK_FILE, os.O_RDWR | os.O_CREAT, 0o600)
    fcntl.flock(holder, fcntl.LOCK_EX)
    with pytest.raises(TimeoutError), AU.rewriting(root):
        pass
    AU.write(root, {"ts": "2026-10-09T00:00:00Z", "action": "late", "engagement": None})
    assert "audit line not written" in caplog.text and not (root / AU.AUDIT_FILE).exists()
    os.close(holder)
    AU.write(root, {"ts": "2026-10-09T00:00:00Z", "action": "now", "engagement": None})
    assert [json.loads(x)["action"] for x in _trail(root / AU.AUDIT_FILE)] == ["now"]


def test_an_append_racing_a_move_loses_no_line(tmp_path):
    root = _root(tmp_path, "box1")
    dest = tmp_path / "moved.jsonl"
    writers, each = 4, 300

    def append(w: int) -> None:
        for i in range(each):
            AU.write(root, {"ts": "2026-10-09T00:00:00Z", "action": f"w{w}-{i}", "engagement": "labs/box1" if i % 2 else None})

    threads = [threading.Thread(target=append, args=(w,)) for w in range(writers)]
    for t in threads:
        t.start()
    moved = 0
    while any(t.is_alive() for t in threads):
        with AU.rewriting(root) as trail:
            moved += trail.move_out("labs/box1", dest)
    for t in threads:
        t.join()
    with AU.rewriting(root) as trail:
        moved += trail.move_out("labs/box1", dest)
    kept = [json.loads(x) for x in _trail(root / AU.AUDIT_FILE)]
    gone = [json.loads(x) for x in _trail(dest)]
    assert sorted(x["action"] for x in kept + gone) == sorted(f"w{w}-{i}" for w in range(writers) for i in range(each))
    assert moved == len(gone) == writers * each // 2 and all(x["engagement"] == "labs/box1" for x in gone)
    assert all(x["engagement"] is None for x in kept)


def test_a_deletion_keeps_the_line_of_an_archive_of_the_engagement_while_that_archive_remains(tmp_path):
    """The slug was made again after it was archived; the archive's `ok` line stays while the archive exists."""
    root = _root(tmp_path, "box1")
    _archived(root, "box1", "20261001T000000Z")
    for rec in (_line(1, "cmd.steer", "labs/box1"), _line(2, "cmd.archive", "labs/box1"),
                _line(3, "cmd.archive", "labs/box1", "refused"), _line(4, "login", None)):
        AU.write(root, rec)
    before = _trail(root / AU.AUDIT_FILE)
    note = LC.delete(root, "labs", "box1", remove_pod=False, **NO_POD)
    assert "; 2 audit line(s) deleted" in note and not (root / "labs" / "box1").exists()
    assert _trail(root / AU.AUDIT_FILE) == [before[1], before[3]]
    assert AU.sweep(root) == AU.Swept(0, 0)


def test_a_move_replaces_the_root_s_trail_by_a_private_file_renamed_over_it(tmp_path):
    """A reader that opened the trail before the move still reads the whole old file, and the new trail is 0600."""
    root = _root(tmp_path, "box1", "other")
    for rec in (_line(1, "cmd.steer", "labs/box1"), _line(2, "cmd.steer", "labs/other"), _line(3, "login", None)):
        AU.write(root, rec)
    trail = root / AU.AUDIT_FILE
    trail.chmod(0o644)                                          # looser than the trail's own mode
    before = _trail(trail)
    with trail.open() as reader:
        _arc, note = LC.archive(root, "labs", "box1", **NO_POD)
        assert reader.read().splitlines() == before and note == "; 1 audit line(s) moved"
    assert _trail(trail) == before[1:] and mode_of(trail) == 0o600
    assert sorted(p.name for p in root.iterdir() if p.is_file()) == [AU.AUDIT_FILE, AU.LOCK_FILE]


def test_a_cli_root_commands_line_names_the_engagement_it_acted_on_so_its_archive_takes_it(tmp_path, monkeypatch):
    """`magi new` runs outside any engagement: its line's engagement is the one the command noted (`audit.noted`)."""
    root = tmp_path / "engagements"
    root.mkdir()
    monkeypatch.setenv("MAGI_ENGAGEMENTS_ROOT", str(root))
    monkeypatch.chdir(tmp_path)
    r = CliRunner().invoke(app, ["new", "box1", "--work", "flag-hunt", "--owner", "lab", "--scope", "host 10.0.0.5", "--root", str(root)])
    assert r.exit_code == 0, r.output
    (line,) = [json.loads(ln) for ln in _trail(root / AU.AUDIT_FILE) if '"cmd.new"' in ln]
    assert line["engagement"] == "labs/box1" and line["method"] == "CLI"
    dst, note = LC.archive(root, "labs", "box1", **NO_POD)
    assert "1 audit line(s) moved" in note
    assert [json.loads(ln)["action"] for ln in _trail(dst / AU.ENGAGEMENT_TRAIL)] == ["cmd.new"]


def test_a_cli_command_s_line_keeps_ordinary_text_as_typed_and_never_a_secret_the_ledger_s_detector_reads(
        tmp_path, monkeypatch):
    """`docs/security.md`: the audit keeps no secret."""
    root = _root(tmp_path, "box1")
    monkeypatch.setenv("MAGI_ENGAGEMENTS_ROOT", str(root))
    monkeypatch.delenv("MAGI_ENGAGEMENT_DIR", raising=False)
    monkeypatch.chdir(tmp_path)
    for text in ("password: Summer2024!", "look at 8080"):
        r = CliRunner().invoke(app, ["note", text, "--eng", "labs/box1"])
        assert r.exit_code == 0, r.output
    assert "Summer2024!" not in (root / AU.AUDIT_FILE).read_text()
    details = [a["detail"] for a in audit_lines(root, "cmd.note")]
    assert len(details) == 2 and "/note password: [secret: redacted]" in details[0] and "/note look at 8080" in details[1]


def test_audit_read_page_filters_and_pages_newest_first(tmp_path):
    """Lines are ordered by `ts`, not by place in the file, since a restore appends older lines."""
    trail = long_trail(_root(tmp_path, "box1"))
    p = AU.read_page(trail, per_page=50)
    assert p.total == 120 and p.pages == 3 and len(p.rows) == 50 and p.rows[0]["action"] == "cmd.steer; probe119"
    assert AU.read_page(trail, page=3, per_page=50).rows[-1]["action"] == "login0"
    assert AU.read_page(trail, page=99, per_page=50).page == 3
    assert p.engagements == ["labs/box1", "labs/other"]
    box = AU.read_page(trail, engagement="labs/box1", per_page=500)
    assert box.total == 60 and all(r["engagement"] == "labs/box1" for r in box.rows)
    none = AU.read_page(trail, engagement=AU.NO_ENGAGEMENT, per_page=500)
    assert none.total == 20 and all(r["engagement"] is None for r in none.rows)
    assert AU.read_page(trail, action="cmd.steer", per_page=500).total == 60
    assert AU.read_page(trail, action="probe1", per_page=500).total == 1          # the second note of "cmd.steer; probe1", no other's start
    assert "probe1" in p.actions and "cmd.steer; probe1" not in p.actions
    refused = AU.read_page(trail, outcome="refused", engagement="labs/other", per_page=500)
    assert refused.total == len([i for i in range(120) if i % 2 == 0 and i % 3 and i % 5 == 0])
    AU.write(trail.parent, {"ts": "2026-10-08T23:59:59Z", "action": "older", "engagement": "labs/box1"})   # last in the file
    rows = [r["action"] for r in AU.read_page(trail, per_page=500).rows]
    assert rows[0] == "cmd.steer; probe119" and rows[-2:] == ["login0", "older"]
    for path in ("/api/e/labs/box1/files", "/api/e/labs/other/files"):             # requests no route named: one entry for them all
        AU.write(trail.parent, {"ts": "2026-10-10T00:00:00Z", "action": f"POST {path}"})
    named = AU.read_page(trail, action="POST", per_page=500)
    assert named.total == 2 and [a for a in named.actions if a.startswith("POST")] == ["POST"]
