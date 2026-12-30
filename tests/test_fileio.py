"""The two primitives of `magi.fileio` every writer and lock holder shares: a bounded wait for a `flock`
(`flock_within`, `flock_wait`, `poll_until`, `apoll_until`) and a file written whole before it takes its name
(`staged`, `write_atomic`)."""
import asyncio
import fcntl
import os
import stat
import threading

import pytest
from fixtures.clock import Clock

from magi import fileio as FI


def _held(path, how=fcntl.LOCK_EX) -> int:
    """A descriptor of its own holding the flock `how` on `path`: another holder, as a second process is."""
    fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
    fcntl.flock(fd, how)
    return fd


def test_a_lock_held_by_another_is_waited_for_its_bound_then_refused_with_a_timeout_error(tmp_path, monkeypatch):
    """`TimeoutError`, an `OSError`, after about `wait` seconds and not before; the block never runs."""
    path = tmp_path / "x.lock"
    other = _held(path)
    ran, clock = [], Clock()
    monkeypatch.setattr(FI, "time", clock)
    with pytest.raises(TimeoutError) as e, FI.flock_within(path, fcntl.LOCK_EX, 0.15):
        ran.append(True)
    assert clock.now == pytest.approx(0.15) and isinstance(e.value, OSError) and str(path) in str(e.value) and not ran
    os.close(other)


def test_a_wait_of_zero_tries_once_and_takes_a_free_lock(tmp_path):
    path = tmp_path / "x.lock"
    with FI.flock_within(path, fcntl.LOCK_EX, 0):
        other = os.open(path, os.O_RDWR)
        assert not FI.try_flock(other, fcntl.LOCK_EX)
        with pytest.raises(TimeoutError), FI.flock_within(path, fcntl.LOCK_SH, 0):
            pass
        os.close(other)
    with FI.flock_within(path, fcntl.LOCK_EX, 0):        # let go when the block ended, and the file stays
        pass
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_a_lock_the_holder_lets_go_of_within_the_wait_is_taken(tmp_path):
    path = tmp_path / "x.lock"
    other = _held(path)
    threading.Timer(0.1, os.close, (other,)).start()
    with FI.flock_within(path, fcntl.LOCK_EX, 5):
        pass


def test_shared_holders_do_not_wait_for_each_other_and_an_exclusive_one_waits_for_them_all(tmp_path):
    path = tmp_path / "x.lock"
    with (FI.flock_within(path, fcntl.LOCK_SH, 0), FI.flock_within(path, fcntl.LOCK_SH, 0),
          pytest.raises(TimeoutError), FI.flock_within(path, fcntl.LOCK_EX, 0.05)):
        pass


def test_only_a_held_lock_reads_as_one_every_other_failure_is_raised(tmp_path):
    """`try_flock` is False for another's hold alone: a descriptor that cannot lock at all is an error, not a lock
    held."""
    path = tmp_path / "x.lock"
    holder = _held(path)
    other = os.open(path, os.O_RDWR)
    assert not FI.try_flock(other, fcntl.LOCK_EX) and not FI.flock_wait(other, fcntl.LOCK_EX, 0)
    os.close(holder)
    assert FI.try_flock(other, fcntl.LOCK_EX)
    os.close(other)
    with pytest.raises(OSError, match="Bad file descriptor"):
        FI.try_flock(other, fcntl.LOCK_EX)


def test_a_flag_the_open_needs_reaches_it(tmp_path):
    """`flags` (a lock's file that must not be a link) are `os.open`'s: a link at the lock's path is refused."""
    real, link = tmp_path / "real", tmp_path / "link"
    real.write_text("")
    link.symlink_to(real)
    with pytest.raises(OSError), FI.flock_within(link, fcntl.LOCK_EX, 0, flags=os.O_NOFOLLOW):
        pass


def test_the_async_wait_sleeps_and_never_holds_the_loop(tmp_path):
    """`apoll_until` answers the first result that is not None, or None at the bound; a ticker task of the loop keeps
    running throughout."""
    path = tmp_path / "x.lock"
    other = _held(path)
    taken = os.open(path, os.O_RDWR)
    ticks = []

    async def tick():
        while True:
            ticks.append(1)
            await asyncio.sleep(0.01)

    async def run():
        ticker = asyncio.create_task(tick())
        try:
            asyncio.get_running_loop().call_later(0.1, os.close, other)
            got = await FI.apoll_until(lambda: True if FI.try_flock(taken, fcntl.LOCK_EX) else None, 5)
            never = await FI.apoll_until(lambda: None, 0.1)
        finally:
            ticker.cancel()
        return got, never

    assert asyncio.run(run()) == (True, None) and len(ticks) >= 8
    os.close(taken)


def test_poll_until_is_tried_once_at_a_zero_wait_and_returns_the_first_result():
    calls = []
    assert FI.poll_until(lambda: calls.append(1), 0) is None and calls == [1]
    answers = iter([None, None, "ok", "late"])
    assert FI.poll_until(lambda: next(answers), 5) == "ok"


def test_a_staged_file_is_renamed_over_its_target_whole_with_its_mode(tmp_path):
    target = tmp_path / "doc"
    target.write_text("old")
    with FI.staged(tmp_path, ".doc.", ".tmp", mode=0o640, fsync=True) as out:
        out.file.write(b"new")
        assert out.path.parent == tmp_path and out.path.name.startswith(".doc.") and target.read_text() == "old"
        out.target = target
    assert target.read_text() == "new" and stat.S_IMODE(target.stat().st_mode) == 0o640
    assert list(tmp_path.iterdir()) == [target]


def test_a_staged_file_that_fails_in_its_block_or_its_rename_is_removed_and_the_target_left_as_it_was(tmp_path):
    target = tmp_path / "doc"
    target.write_text("old")
    with pytest.raises(RuntimeError, match="stream broke"), FI.staged(tmp_path, ".doc.", ".tmp") as out:
        out.file.write(b"part")
        out.target = target
        raise RuntimeError("stream broke")
    assert target.read_text() == "old" and list(tmp_path.iterdir()) == [target]
    missing = tmp_path / "no-such-dir" / "doc"                   # the rename fails: the staged file goes too
    with pytest.raises(FileNotFoundError), FI.staged(tmp_path, ".doc.", ".tmp") as out:
        out.file.write(b"new")
        out.target = missing
    assert list(tmp_path.iterdir()) == [target]


def test_a_staged_file_the_body_names_no_target_for_is_removed(tmp_path):
    with FI.staged(tmp_path, ".a.", ".tmp") as out:
        out.file.write(b"x")
    assert list(tmp_path.iterdir()) == []


def test_write_atomic_leaves_no_temporary_file_behind_a_failed_write(tmp_path, monkeypatch):
    target = tmp_path / "doc"
    FI.write_atomic(target, "old")
    monkeypatch.setattr(os, "replace", lambda *a: (_ for _ in ()).throw(OSError("disk full")))
    with pytest.raises(OSError, match="disk full"):
        FI.write_atomic(target, "new", fsync=True)
    assert target.read_text() == "old" and list(tmp_path.iterdir()) == [target]
