"""The data refresh of a run's start (`mcp.datarefresh`): its pod scripts run in this host's `sh` through an in-memory
pod (`MemoryPod`), over a local copy of the image's Exploit-DB checkout, its upstream and stand-ins of
ProjectDiscovery's tools that record how they were called. Nothing contacts another host."""
from __future__ import annotations

import dataclasses
import datetime
import fcntl
import os
import subprocess
import threading
import time
from pathlib import Path

import pytest
from fixtures.ledger_seed import each_line
from fixtures.pod import MemoryPod, needs, run_sh, write_tree

from magi.exec.pipelines import flags_given
from magi.exec.service import ExecError
from magi.mcp import datarefresh as DRF

pytestmark = needs("git", "flock", "timeout")

_SCRIPT = "#!/bin/sh\necho searchsploit {}\n"
_RC = 'path_array+=("/opt/exploitdb")\n'
# A ProjectDiscovery tool: no `#!` line, as a binary has none (`sh` runs it). `@BIN@` is the image's bin, with its
# `calls` and the releases `-up` renames over the running file, twice as upstream's updater does.
_TOOL = r"""d='@BIN@' v=@VERSION@ c=${0##*/}
echo "$c $*" >> "$d/calls"
case $1 in
  -version) [ "$v" = none ] && { echo "$c: error while loading shared libraries" >&2; exit 127; }
            echo "[INF] Current Version: $v" >&2;;
  -h) printf 'Flags:\nINPUT:\n'; printf '   %s\n' @FLAGS@;;
  -up) while [ -e "$d/hold" ]; do sleep 0.05; done
       [ -e "$d/fail-up" ] && { echo "[updater] hit github ratelimit while downloading latest release" >&2; exit 1; }
       [ -e "$d/release/$c" ] || exit 0
       cp "$d/release/$c" "$0.new"; chmod 755 "$0.new"; mv "$0" "$0.old"; mv "$0.new" "$0"; rm "$0.old";;
  -ut) [ -e "$d/fail-ut" ] && { echo "templates download failed" >&2; exit 1; }; echo new > "$d/templates";;
  -validate) for t in a.yaml b.yaml a.yaml; do echo "[ERR] Error occurred parsing template /root/nuclei-templates/$t: x" >&2; done
             exit 1;;
esac
"""


def _tool(tool: str, at: Path, version: str, *, image: Path, without: str = "") -> Path:
    """The stand-in `tool` at `at`, whose help names every flag the pipelines give it but `without`, each beside a
    long name as upstream prints them."""
    flags = " ".join(f"'{f}, -{tool}-{f[1:]} string[]  what -gone is'" for f in flags_given(tool) if f != without)
    write_tree(at.parent, {at.name: _TOOL.replace("@BIN@", str(image)).replace("@VERSION@", version)
                           .replace("@FLAGS@", flags or "''")})
    at.chmod(0o755)
    return at


def _git(path: Path, *args: str) -> str:
    return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c",
                           "commit.gpgsign=false", "-c", "init.defaultBranch=main", *args], cwd=path, check=True,
                          capture_output=True, text=True).stdout.strip()


def _commit(repo: Path, files: dict[str, str]) -> str:
    write_tree(repo, files)
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "snapshot")
    return _git(repo, "rev-parse", "HEAD")


def _pod(tmp_path: Path) -> tuple[MemoryPod, Path, Path]:
    """A pod whose shell is this host's: a depth-1 Exploit-DB clone one commit behind upstream, and a stand-in nuclei
    on PATH with a newer release. Returns the pod, the checkout and the upstream."""
    upstream = tmp_path / "upstream"
    upstream.mkdir()
    _git(upstream, "init", "-q")
    _commit(upstream, {"searchsploit": _SCRIPT.format(1), ".searchsploit_rc": _RC,
                       "files_exploits.csv": "id,file\n1,exploits/one.txt\n", "exploits/one.txt": "one\n",
                       "files_shellcodes.csv": "id\n", "shellcodes/.keep": ""})
    src = tmp_path / "opt-tools" / "exploitdb"
    _git(tmp_path, "clone", "-q", "--depth", "1", f"file://{upstream}", str(src))
    _commit(upstream, {"searchsploit": _SCRIPT.format(2), ".searchsploit_rc": 'path_array+=("/elsewhere")\n',
                       "files_exploits.csv": "id,file\n1,exploits/one.txt\n2,exploits/two.txt\n",
                       "exploits/two.txt": "two\n"})
    stubs = tmp_path / "image-bin"
    _tool("nuclei", stubs / "nuclei", "v3.4.1", image=stubs)
    _tool("nuclei", stubs / "release" / "nuclei", "v3.4.2", image=stubs)
    pod = MemoryPod(reply=lambda script, args: run_sh(["sh", "-c", script, "sh", *args]))
    pod.prelude = f"export PATH='{stubs}:{os.environ['PATH']}'\n"
    return pod, src, upstream


def _copies(tmp_path: Path, src: Path, upstream: Path) -> tuple[DRF.Copy, DRF.Copy]:
    """EXPLOITDB and TEMPLATES at the test's paths, their stamps in the test's pod home."""
    home = tmp_path / "home" / ".magi" / "refreshed"
    return (dataclasses.replace(DRF.EXPLOITDB, stamp=str(home / "exploitdb"), lock=str(src),
                                args=(f"file://{upstream}",)),
            dataclasses.replace(DRF.TEMPLATES, stamp=str(home / "nuclei"), lock=str(home)))


def _today() -> str:
    return datetime.datetime.now(datetime.UTC).date().isoformat()


def test_a_copy_is_refreshed_at_most_once_a_day_and_a_failed_refresh_keeps_it(tmp_path):
    pod, src, upstream = _pod(tmp_path)
    exploitdb, templates = _copies(tmp_path, src, upstream)
    calls, said, today = tmp_path / "image-bin" / "calls", [], _today()

    assert DRF.refresh(pod, said.append, (exploitdb, templates)) == [0, 0]
    assert "2,exploits/two.txt" in (src / "files_exploits.csv").read_text()
    assert (src / "exploits" / "two.txt").read_text() == "two\n"
    assert Path(exploitdb.stamp).read_text() == f"{today} {today}\n"
    assert Path(templates.stamp).read_text() == f"{today} {today} v3.4.1 2\n"       # nuclei's version, those not loaded
    assert calls.read_text().split("\n")[:-1] == ["nuclei -ut -silent", "nuclei -validate -duc -nc", "nuclei -version"]
    assert each_line(said, ("Exploit-DB refreshed", today), ("nuclei templates refreshed", today, "2 templates", "v3.4.1"))

    # the same day: neither is tried again, whatever upstream holds now, and the log says what the first did
    _commit(upstream, {"exploits/three.txt": "three\n"})
    said.clear()
    assert DRF.refresh(pod, said.append, (exploitdb, templates)) == [DRF.SKIPPED_TODAY] * 2
    assert not (src / "exploits" / "three.txt").exists()
    assert each_line(said, ("Exploit-DB already refreshed", today), ("nuclei templates already refreshed", today, "2 templates", "v3.4.1"))
    said.clear()
    assert calls.read_text().count("-ut") == 1

    # the next day, upstream unreachable and nuclei's download failing: both copies kept, the attempt stamped
    Path(exploitdb.stamp).write_text("2000-01-01 2000-01-01\n")
    Path(templates.stamp).write_text("2000-01-01 2000-01-01 v3.4.1 0\n")
    (tmp_path / "image-bin" / "fail-ut").touch()
    before = (src / "files_exploits.csv").read_text()
    broken = dataclasses.replace(exploitdb, args=(f"file://{tmp_path}/gone",))
    codes = DRF.refresh(pod, said.append, (broken, templates))
    assert codes[0] not in (0, None) and codes[1] == 1
    assert (src / "files_exploits.csv").read_text() == before
    assert (tmp_path / "image-bin" / "templates").read_text() == "new\n"           # the first day's templates stay
    assert Path(exploitdb.stamp).read_text() == f"{today} 2000-01-01\n"
    assert DRF.refreshed(Path(exploitdb.stamp).read_text()) == "2000-01-01"
    assert DRF.refreshed(Path(templates.stamp).read_text()) == "2000-01-01"
    assert each_line(said, ("Exploit-DB failed", f"exit {codes[0]}"), ("nuclei templates failed", "exit 1", "templates download failed"))

    # started again that day: tried, with the day each copy is of; one no refresh ever reached says so
    said.clear()
    assert DRF.refresh(pod, said.append, (broken, templates)) == [DRF.SKIPPED_TODAY] * 2
    assert each_line(said, ("Exploit-DB already tried", "since 2000-01-01"), ("nuclei templates already tried", "since 2000-01-01", "; 2 "))
    Path(exploitdb.stamp).write_text(f"{today} -\n")
    DRF.refresh(pod, said.append, (exploitdb,))
    assert "Exploit-DB already tried" in said[2] and "never refreshed" in said[2]


def test_a_start_beside_the_refresh_an_ended_run_left_waits_for_it_and_says_how_it_ended(tmp_path):
    """The left refreshes go on in the pod unread; the next start logs how they ended and runs none twice."""
    pod, src, upstream = _pod(tmp_path)
    exploitdb, templates = _copies(tmp_path, src, upstream)
    nuclei = DRF.Copy("nuclei", f"{templates.lock}/tools/nuclei", templates.lock, 20, DRF.TOOL_SH,
                      (str(tmp_path / "my-resources"), "nuclei"), DRF._tool_said)
    copies, today, hold = (exploitdb, nuclei), _today(), tmp_path / "image-bin" / "hold"
    write_tree(src, {".git/info/attributes": "files_exploits.csv filter=held\n"})
    _git(src, "config", "filter.held.smudge", f"while [ -e '{hold}' ]; do sleep 0.05; done; cat")
    hold.touch()
    left: list[subprocess.Popen[bytes]] = []
    answer = pod.reply

    def ended(script: str, args: list[str]) -> tuple[int, str, str]:
        left.append(subprocess.Popen(["sh", "-c", script, "sh", *args], stdout=subprocess.DEVNULL,
                                     stderr=subprocess.DEVNULL))
        raise ExecError("the run's process ended")

    said: list[str] = []
    second = threading.Thread(target=DRF.refresh, args=(pod, said.append, copies))
    try:
        pod.reply = ended
        DRF.refresh(pod, lambda _said: None, copies)
        deadline = time.monotonic() + 20
        while not all(Path(c.stamp).exists() for c in copies) and time.monotonic() < deadline:
            time.sleep(0.02)
        pod.reply = answer
        second.start()
        time.sleep(0.5)                              # a start that did not wait would have read the attempt's stamp
        assert said == []
    finally:
        hold.unlink()
        codes = [p.wait(30) for p in left]
        if second.ident is not None:
            second.join(30)
    assert codes == [0, 0]
    assert each_line(said, ("Exploit-DB already refreshed", today), ("nuclei already refreshed", today, "v3.4.1 → v3.4.2"))
    assert "2,exploits/two.txt" in (src / "files_exploits.csv").read_text()
    assert (tmp_path / "image-bin" / "calls").read_text().count("-up") == 1


def test_a_start_that_waited_past_midnight_reads_the_day_and_the_tool_as_the_first_left_them(tmp_path):
    """The stamp names the new day and the version the file has now, not those of before the wait."""
    pod, _src, _upstream = _pod(tmp_path)
    image, home, day = tmp_path / "image-bin", tmp_path / "home", tmp_path / "day"
    write_tree(image, {"date": f"#!/bin/sh\ncat '{day}'\n"})
    (image / "date").chmod(0o755)
    day.write_text("2026-12-23\n")
    home.mkdir()
    (image / "release" / "nuclei").unlink()
    nuclei = DRF.Copy("nuclei", str(home / "tools" / "nuclei"), str(home), 20, DRF.TOOL_SH,
                      (str(tmp_path / "my-resources"), "nuclei"), DRF._tool_said)
    said: list[str] = []
    waiting = threading.Thread(target=DRF.refresh, args=(pod, said.append, (nuclei,)))
    lock = os.open(home, os.O_RDONLY)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX)
        waiting.start()
        time.sleep(0.5)                              # a start that reads before it waits has read by now
        assert said == []
        _tool("nuclei", image / "nuclei", "v3.4.2", image=image)
        day.write_text("2026-12-24\n")
    finally:
        os.close(lock)
        if waiting.ident is not None:
            waiting.join(30)
    assert Path(nuclei.stamp).read_text() == "2026-12-24 2026-12-24 v3.4.2 v3.4.2 0\n"
    assert each_line(said, ("nuclei refreshed 2026-12-24", "v3.4.2")) and "→" not in said[0]


def test_a_copy_the_image_lacks_or_whose_attempt_cannot_be_stamped_is_skipped(tmp_path):
    pod, src, upstream = _pod(tmp_path)
    exploitdb, _templates = _copies(tmp_path, src, upstream)
    said: list[str] = []
    absent = dataclasses.replace(exploitdb, lock=str(tmp_path / "none"))
    unstamped = dataclasses.replace(exploitdb, stamp=str(tmp_path / "ro" / "stamp"))
    (tmp_path / "ro").mkdir(mode=0o555)
    if os.access(tmp_path / "ro", os.W_OK):
        pytest.skip("a directory of mode 0555 is writable here (root)")
    assert DRF.refresh(pod, said.append, (absent, unstamped)) == [DRF.NOT_PROVISIONED, DRF.UNSTAMPED]
    assert each_line(said, ("Exploit-DB skipped",), ("Exploit-DB skipped", f"{tmp_path}/ro/stamp"))
    assert "exploits/two.txt" not in (src / "files_exploits.csv").read_text()


def test_a_refresh_takes_no_code_of_exploitdb(tmp_path):
    """Only the database moves: HEAD, the script MAGI runs and its rc stay, though upstream changed them."""
    pod, src, upstream = _pod(tmp_path)
    exploitdb, _templates = _copies(tmp_path, src, upstream)
    head = _git(src, "rev-parse", "HEAD")
    kept = {p: p.read_bytes() for p in (src / "searchsploit", src / ".searchsploit_rc")}
    assert DRF.refresh(pod, lambda _said: None, (exploitdb,)) == [0]
    assert "2,exploits/two.txt" in (src / "files_exploits.csv").read_text()            # the database moved
    assert _git(src, "rev-parse", "HEAD") == head
    assert {p: p.read_bytes() for p in kept} == kept


@pytest.fixture
def started(tmp_path, monkeypatch):
    """A pod holding the tools at v1.0.0: (image bin, pod, `start`). `start()` runs a run start's refresh to its end
    and returns what the log said of each copy, by name."""
    pod, src, upstream = _pod(tmp_path)
    image, home = tmp_path / "image-bin", tmp_path / "home" / ".magi" / "refreshed"
    exploitdb, templates = _copies(tmp_path, src, upstream)
    for name, value in (("EXPLOITDB", exploitdb), ("TEMPLATES", templates), ("STAMPS", str(home)),
                        ("POD_MOUNT", str(tmp_path / "my-resources"))):
        monkeypatch.setattr(DRF, name, value)
    for tool in DRF.TOOLS:
        _tool(tool, image / tool, "v1.0.0", image=image)
    (image / "release" / "nuclei").unlink()

    def start() -> dict[str, str]:
        said: list[str] = []
        DRF.start(pod, said.append).join(60)
        heads = [line.removeprefix("  data refresh: ") for line in said]
        names = ["Exploit-DB", *DRF.TOOLS, "nuclei templates"]
        assert len(heads) == len(names) and all(h.startswith(f"{n} ") for h, n in zip(heads, names))
        return {n: h.removeprefix(f"{n} ") for h, n in zip(heads, names)}

    return image, pod, start


def _ups(image: Path) -> list[str]:
    return [line.split()[0] for line in (image / "calls").read_text().splitlines() if line.endswith(" -up")]


def test_each_tool_is_updated_once_a_day_and_the_log_names_its_version_at_every_start(started):
    image, _pod, start = started
    today, held = _today(), (image / "katana").read_bytes()
    release = _tool("naabu", image / "release" / "naabu", "2.8.0", image=image)

    said = start()
    assert said["naabu"] == f"refreshed {today}; v1.0.0 → 2.8.0"
    assert (image / "naabu").read_bytes() == release.read_bytes()
    for tool in set(DRF.TOOLS) - {"naabu"}:                   # already its upstream's latest
        assert said[tool] == f"refreshed {today}; v1.0.0"
    assert (image / "katana").read_bytes() == held
    assert sorted(_ups(image)) == sorted(DRF.TOOLS)
    assert not (image / ".magi-refresh").exists()

    _tool("naabu", image / "release" / "naabu", "2.9.0", image=image)
    said = start()
    assert said["naabu"].startswith("already refreshed") and said["naabu"].endswith("; v1.0.0 → 2.8.0")
    assert said["httpx"].startswith("already refreshed") and said["httpx"].endswith("; v1.0.0")
    assert sorted(_ups(image)) == sorted(DRF.TOOLS)


@pytest.mark.parametrize("tool", DRF.TOOLS)
def test_a_release_without_a_flag_the_pipelines_give_the_tool_never_takes_its_place(started, tool):
    """The log names the flag, at the next start of the day too."""
    image, _pod, start = started
    held, gone = (image / tool).read_bytes(), flags_given(tool)[-1]
    _tool(tool, image / "release" / tool, "v2.0.0", image=image, without=gone)
    kept = f"v1.0.0 kept: v2.0.0 has no {gone}"
    assert kept in start()[tool]
    assert (image / tool).read_bytes() == held
    assert kept in start()[tool]


def test_a_release_that_does_not_run_and_a_failed_download_leave_the_image_s_copy(started):
    image, _pod, start = started
    held = {t: (image / t).read_bytes() for t in DRF.TOOLS}
    _tool("naabu", image / "release" / "naabu", "none", image=image)
    assert each_line([start()["naabu"]], ("not refreshed (naabu: error while loading shared libraries)", "v1.0.0 kept"))
    for stamp in (Path(DRF.STAMPS) / "tools").iterdir():
        stamp.write_text("2000-01-01 2000-01-01 v1.0.0 v1.0.0 0\n")
    (image / "fail-up").touch()
    said = start()
    for tool in DRF.TOOLS:
        assert each_line([said[tool]], ("failed (exit 1)", "[updater] hit github ratelimit", "v1.0.0"))
    assert {t: (image / t).read_bytes() for t in DRF.TOOLS} == held
    assert each_line([start()["dnsx"]], ("already tried", "since 2000-01-01", "v1.0.0", "exit 1"))
    Path(DRF.STAMPS, "tools", "dnsx").write_text(f"{_today()} - v1.0.0 v1.0.0 open\n")          # the pod stopped under it
    assert each_line([start()["dnsx"]], ("already tried", "never refreshed", "v1.0.0", "did not end"))


def test_the_file_a_job_runs_is_the_one_updated(started, tmp_path):
    """First on PATH, through a link and past an asdf shim that answers only from home. An absent tool, a
    My-Resources one and another program of the same name are left alone."""
    image, pod, start = started
    mount, shims, installs, first, home = (tmp_path / d for d in ("my-resources", "shims", "installs", "first", "home"))
    home.mkdir()
    for tool in DRF.TOOLS:
        _tool(tool, image / "release" / tool, "v2.0.0", image=image)
    (image / "subfinder").unlink()                                          # absent
    _tool("katana", mount / "bin" / "katana", "v0.9.0", image=image)            # the operator's pin
    _tool("tlsx", mount / "opt" / "tlsx", "v0.8.0", image=image)
    first.mkdir()
    (first / "tlsx").symlink_to(mount / "opt" / "tlsx")
    _tool("naabu", installs / "naabu", "v1.1.0", image=image)               # behind asdf's shim
    _tool("dnsx", installs / "dnsx", "v1.1.0", image=image)                 # behind a link
    (first / "dnsx").symlink_to(installs / "dnsx")
    write_tree(shims, {"naabu": '#!/usr/bin/env bash\n# asdf-plugin: golang 1.22.2\nexec asdf exec "naabu" "$@"\n',
                       "asdf": f'#!/bin/sh\n[ "$(pwd)" = "{home}" ] || exit 126\n[ "$1" = which ] && echo "{installs}/$2" && exit\nshift; exec "{installs}/$@"\n',
                       "httpx": "#!/bin/sh\necho 'Error: No such option: -e' >&2; exit 2\n"})     # the Python client
    for f in shims.iterdir():
        f.chmod(0o755)
    pod.prelude = f"export HOME='{home}' PATH='{mount}/bin:{first}:{shims}:{image}:{os.environ['PATH']}'\n"
    alone = [mount / "bin" / "katana", mount / "opt" / "tlsx", shims / "httpx", shims / "naabu",
             *(image / t for t in ("katana", "tlsx", "httpx", "naabu", "dnsx"))]
    held = {p: p.read_bytes() for p in alone}

    today, said = _today(), start()
    assert said["naabu"] == said["dnsx"] == f"refreshed {today}; v1.1.0 → v2.0.0"
    assert (installs / "naabu").read_bytes() == (image / "release" / "naabu").read_bytes()
    assert (first / "dnsx").is_symlink()
    assert (installs / "dnsx").read_bytes() == (image / "release" / "dnsx").read_bytes()
    assert said["subfinder"].startswith("skipped")
    assert each_line([said[t] for t in ("katana", "tlsx", "httpx")], ("left alone", "v0.9.0", "My-Resources"),
                     ("left alone", "v0.8.0", "My-Resources"), ("left alone", f"{shims}/httpx"))
    assert {p: p.read_bytes() for p in alone} == held
    assert sorted(_ups(image)) == ["dnsx", "naabu", "nuclei"]


def test_a_scan_started_while_its_tool_is_replaced_runs_the_old_file_or_the_new_one(started):
    """Upstream's updater leaves the file's name absent between its two renames: no start of the tool meets that."""
    image, _pod, start = started
    _tool("naabu", image / "release" / "naabu", "v2.0.0", image=image)
    seen, done = set[str](), threading.Event()

    def scan() -> None:
        while not done.is_set():
            r = subprocess.run(["sh", "-c", f"'{image}/naabu' -version"], capture_output=True, text=True, check=False)
            seen.add(r.stderr)

    scans = [threading.Thread(target=scan) for _ in range(3)]
    for t in scans:
        t.start()
    try:
        assert start()["naabu"].endswith("v1.0.0 → v2.0.0")
        time.sleep(0.2)
    finally:
        done.set()
        for t in scans:
            t.join()
    assert seen == {"[INF] Current Version: v1.0.0\n", "[INF] Current Version: v2.0.0\n"}


def test_a_search_beside_a_refresh_reads_the_old_database_or_the_new_one_whole(tmp_path):
    """The files the new index names are there by the time it is."""
    pod, src, upstream = _pod(tmp_path)
    exploitdb, _templates = _copies(tmp_path, src, upstream)
    new = "id,file\n1,exploits/one.txt\n2,exploits/two.txt\n" + "#\n" * 10_000_000
    _commit(upstream, {"files_exploits.csv": new})
    index, two = src / "files_exploits.csv", src / "exploits" / "two.txt"
    old, seen, done = index.read_text(), [], threading.Event()

    def read() -> None:
        while not done.is_set():
            try:
                text = index.read_text()
            except OSError as e:
                seen.append(type(e).__name__)
                continue
            if text == new and not two.exists():
                seen.append("the new index before its file")
            elif text not in (old, new):
                seen.append(f"partial, {len(text)} characters")

    reader = threading.Thread(target=read)
    reader.start()
    try:
        assert DRF.refresh(pod, lambda _said: None, (exploitdb,)) == [0]
    finally:
        done.set()
        reader.join()
    assert seen[:5] == []
    assert index.read_text() == new


@pytest.mark.parametrize("stop", ["no-room", "times-out"])
def test_a_refresh_that_stops_while_writing_the_files_leaves_the_copy_it_found(tmp_path, stop):
    """A write fails (a file-size limit, as a full disk would) or outlasts the step's timeout; the next refresh that
    can write every file succeeds."""
    pod, src, upstream = _pod(tmp_path)
    exploitdb, _templates = _copies(tmp_path, src, upstream)
    said, prelude = [], pod.prelude
    new = "id,file\n1,exploits/one.txt\n2,exploits/two.txt\n" + "#\n" * 500_000
    _commit(upstream, {"files_exploits.csv": new})
    if stop == "no-room":
        pod.prelude += "ulimit -f 200\n"
    else:
        write_tree(src, {".git/info/attributes": "files_exploits.csv filter=slow\n"})
        _git(src, "config", "filter.slow.smudge", "sleep 30; cat")
        exploitdb = dataclasses.replace(exploitdb, timeout=3)

    def copy() -> dict[str, str]:
        return {str(p.relative_to(src)): p.read_text() for p in src.rglob("*")
                if p.is_file() and ".git" not in p.parts}

    before = copy()
    assert DRF.refresh(pod, said.append, (exploitdb,)) != [0]
    assert copy() == before
    assert "the copy is kept" in said[0]
    pod.prelude = prelude
    (src / ".git" / "info" / "attributes").unlink(missing_ok=True)
    Path(exploitdb.stamp).write_text("2000-01-01 2000-01-01\n")
    assert DRF.refresh(pod, said.append, (exploitdb,)) == [0]
    assert (src / "exploits" / "two.txt").read_text() == "two\n"
    assert (src / "files_exploits.csv").read_text() == new
