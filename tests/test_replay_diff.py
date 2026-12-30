"""scripts/replay/diff.py names the source files that differ between the code roots of two replay runs: the line the
gate prints beside `changed N`, which says whether OLD vs NEW compared any changed code at all. A file only NEW's code
root has counts when git lists it there, so bytecode the work tree ignores is no difference. And the gate itself
(run.sh) runs OLD again only where OLD and NEW differ."""
import json
import os
import re
import subprocess
import sys

import pytest
from fixtures.replay_gate import DIR, load

diff = load("diff")
replay = load("replay")

COUNT = re.compile(r"(\d+) source file\(s\) differ between OLD and NEW: (.*)")
OLD = {"magi/a.py": "a = 1\n", "magi/b.py": "b = 1\n", "magi/c.py": "c = 1\n", "magi/web/d.ts": "d\n"}
BYTECODE = "magi/__pycache__/a.cpython-312.pyc"


def _run_of(tmp_path, name: str, files: dict[str, str], *, ignored: tuple[str, ...] = ()):
    """A replay run's jsonl over code root `name`. `ignored` makes it a git work tree and names bytecode in the meta
    by hand (`replay.py` never does), so only diff.py's reading of git keeps it out."""
    root = tmp_path / name
    for rel, text in {**files, **dict.fromkeys(ignored, "x")}.items():
        (root / "src" / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / "src" / rel).write_text(text)
    sources = replay.source_hashes(root / "src")
    if ignored:
        subprocess.run(["git", "init", "-q", str(root)], check=True)
        (root / ".gitignore").write_text("__pycache__/\n")
        sources |= dict.fromkeys(ignored, "0" * 12)
    meta = {"label": name, "code_root": str(root), "sources": sources, "moved": False}
    call = {"eng": "e", "transcript": "handler-1", "index": 0, "line": 1, "tool": "exec", "args": {"command": "id"},
            "verdict": "ok", "result": "uid=0", "result_sha": "s", "effects": [], "recorded": "none",
            "recorded_head": ""}
    path = tmp_path / f"{name}.jsonl"
    path.write_text(json.dumps({"meta": meta}) + "\n" + json.dumps(call) + "\n")
    return path


def _summary(monkeypatch, capsys, tmp_path, old, new) -> list[str]:
    """What `diff.py OLD NEW --report FILE` prints, as run.sh prints it beside each comparison; it exits clean."""
    monkeypatch.setattr(sys, "argv", ["diff.py", str(old), str(new), "--report", str(tmp_path / "report.txt")])
    assert diff.main() == 0
    return capsys.readouterr().out.splitlines()


def test_the_source_files_that_differ_between_the_code_roots_are_counted_and_named(tmp_path, monkeypatch, capsys):
    """A file changed, one removed and one added count; an unchanged one and bytecode git ignores do not."""
    new = {**OLD, "magi/a.py": "a = 2\n", "magi/e.py": "e = 1\n"}
    del new["magi/c.py"]
    lines = _summary(monkeypatch, capsys, tmp_path, _run_of(tmp_path, "old", OLD),
                     _run_of(tmp_path, "new", new, ignored=(BYTECODE,)))
    [(count, names)] = [m.groups() for line in lines if (m := COUNT.fullmatch(line))]
    assert int(count) == 3 and names.split(", ") == ["magi/a.py", "magi/c.py", "magi/e.py"]


@pytest.mark.parametrize("ignored", [(), (BYTECODE,)], ids=["same", "bytecode"])
def test_code_roots_that_hold_the_same_sources_are_said_to_differ_in_none(tmp_path, monkeypatch, capsys, ignored):
    lines = _summary(monkeypatch, capsys, tmp_path, _run_of(tmp_path, "old", OLD),
                     _run_of(tmp_path, "new", OLD, ignored=ignored))
    assert not any(COUNT.fullmatch(line) for line in lines)
    assert any(line.startswith("no source file differs") for line in lines)


# The gate's python: replay.py becomes one call answered by the code root's `src/magi/answer` ("VERDICT TEXT"),
# "again" added to the second OLD's text where the root holds `src/magi/noisy`; other scripts are the real ones.
GATE_PYTHON = """#!{python}
import json, os, pathlib, sys
script, *args = sys.argv[1:]
if not script.endswith("/replay.py"):
    os.execv(sys.executable, [sys.executable, script, *args])
magi, out = pathlib.Path(args[0], "src/magi"), pathlib.Path(args[1])
verdict, text = (magi / "answer").read_text().split()
if (magi / "noisy").exists() and "old-b" in out.name:
    text += "again"
call = dict(eng="e", transcript="handler-1", index=0, line=1, tool="exec", args=dict(command="id"), verdict=verdict,
            result=text, result_sha=text, effects=[], recorded="none", recorded_head="")
out.write_text(json.dumps(dict(meta=dict(label="x"))) + "\\n" + json.dumps(call) + "\\n")
"""


@pytest.mark.parametrize(("new", "noisy", "again", "status"), [
    ("ok uid=0", False, False, 0),
    ("ok uid=1", False, True, 0),
    ("REFUSED no", False, True, 1),
    ("ok uid=1", True, True, 1),
], ids=["same", "text", "verdict", "noise"])
def test_the_gate_runs_old_again_only_where_old_and_new_differ(tmp_path, new, noisy, again, status):
    """A second OLD run in the work dir is this round's own: the round before it, over the same dir, made one."""
    root, work = tmp_path / "root", tmp_path / "work"
    magi, python, calls = root / "src" / "magi", tmp_path / "python", tmp_path / "calls.jsonl"
    (root / "content").mkdir(parents=True)
    magi.mkdir(parents=True)
    for path, text in ((magi / "answer", "ok uid=0"), (root / "content" / "x", ""), (root / "harness.default.yaml", ""),
                       (calls, "{}\n"), (python, GATE_PYTHON.format(python=sys.executable))):
        path.write_text(text)
    if noisy:
        (magi / "noisy").touch()
    python.chmod(0o755)
    git = ["git", "-C", str(root), "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false"]
    for args in (["init", "-q"], ["add", "-A"], ["commit", "-qm", "x"]):
        subprocess.run([*git, *args], check=True)

    def gate(answer: str) -> subprocess.CompletedProcess[str]:
        (magi / "answer").write_text(answer)
        return subprocess.run(["bash", str(DIR / "run.sh"), str(root)], capture_output=True, text=True, timeout=60,
                              check=False, env={**os.environ, "PY": str(python), "REPLAY_DIR": str(work),
                                                "REPLAY_CORPUS": str(tmp_path), "REPLAY_CALLS": str(calls),
                                                "REPLAY_PANE": "line"})

    gate("REFUSED before")
    assert (work / "line-old-b.jsonl").exists()
    r = gate(new)
    assert r.returncode == status, r.stdout + r.stderr
    assert (work / "line-old-b.jsonl").exists() == (work / "line-old-old.txt").exists() == again
    assert ("second run not needed" in r.stdout) != again


def test_each_command_of_a_batch_is_compared_on_its_own(tmp_path):
    """The commands of one batch call are calls of their own in a comparison (each its `part`): a command whose
    verdict moved is one changed call, named with its part, and the other is compared beside it."""
    def run(name: str, second: str) -> tuple[dict, dict]:
        rows = [{"eng": "e", "transcript": "handler-1", "index": 0, "part": n, "line": 1, "tool": "exec_batch",
                 "args": {"command": c}, "verdict": v, "result": v, "result_sha": v, "effects": [],
                 "recorded": "none", "recorded_head": ""} for n, c, v in ((1, "id", "ok"), (2, "nc 203.0.113.9 80", second))]
        path = tmp_path / f"{name}.jsonl"
        path.write_text("".join(json.dumps(r) + "\n" for r in ({"meta": {"label": name}}, *rows)))
        return diff.load(path)

    (old_meta, old), (new_meta, new) = run("old", "REFUSED"), run("new", "ok")
    cmp = diff.Comparison(old_meta, new_meta, old, new)
    assert len(cmp.replayed) == 2 and [a["part"] for a, _ in cmp.changed] == [2]
    assert "#0 command 2 (line 1)" in diff.where(cmp.changed[0][0])


def test_a_side_replayed_before_the_walk_counters_existed_shows_no_walk_counts_not_zeros(tmp_path):
    """OLD carries no `walks`: the per-tool table says n/a for it, and the heaviest calls are the ones NEW measured,
    each with OLD said not counted; a call NEW did not measure is not ranked."""
    def row(index: int, walks: dict | None) -> dict:
        return {"eng": "e", "transcript": "handler-1", "index": index, "line": 1, "tool": "exec", "args": {"command": "id"},
                "verdict": "ok", "result": "ok", "result_sha": "s", "effects": [], "recorded": "none",
                "recorded_head": "", **({"walks": walks} if walks else {})}

    def run(name: str, rows: list[dict]) -> tuple[dict, dict]:
        path = tmp_path / f"{name}.jsonl"
        path.write_text("".join(json.dumps(r) + "\n" for r in ({"meta": {"label": name}}, *rows)))
        return diff.load(path)

    count = {"walk": 3, "lines": 7, "pod_walk": 0, "pod_lines": 0}
    (old_meta, old), (new_meta, new) = run("old", [row(0, None), row(1, None)]), run("new", [row(0, count), row(1, None)])
    text = "\n".join(diff.report(diff.Comparison(old_meta, new_meta, old, new)))
    [table] = [line for line in text.splitlines() if line.startswith("exec") and "n/a" in line]
    assert table.split()[1:] == ["2", "n/a", "n/a", "1.5", "3.5"]
    assert "OLD not counted, NEW 3 walk() 7 Line" in text
    assert text.count("walk() 7 Line") == 1 and "OLD 0 walk()" not in text
    assert "NEW not counted" not in text


def test_the_command_words_no_row_names_are_those_of_programs_no_row_names():
    """Not counted: an expansion or a path, a builtin, the wrapper before a program and the words of an inline
    program. A program in a substitution counts."""
    unrowed = load("fakepod").unrowed
    line = ("sudo mytool -x 192.0.2.1 | grep a; $T x; ./run.sh; cd /tmp; echo $(othertool -v); "
            "python3 -c 'import os; os.system(\"thirdtool\")'; hashcat64.bin -m 0 h.txt w.txt")
    assert unrowed(line) == (7, ["mytool", "othertool"])


def test_the_command_words_no_row_names_count_each_command_a_command_runs_and_each_place_a_text_is_written():
    """`eval mytool` runs `mytool` from its own words, which hold no text of their own; `$(x) $(x)` and `sh -c x;
    sh -c x` hold one text twice, read once: each is counted as often as the line writes it."""
    unrowed = load("fakepod").unrowed
    assert unrowed("eval mytool") == (2, ["mytool"])
    assert unrowed('echo "$(mytool) $(mytool)"') == (3, ["mytool", "mytool"])
    assert unrowed("sh -c othertool; sh -c othertool") == (4, ["othertool", "othertool"])


def test_the_command_words_no_row_names_are_counted_over_the_replayed_calls(tmp_path, monkeypatch, capsys):
    """A skipped call is not counted, and a run whose records hold no count says so rather than zero."""
    def row(index: int, commands: dict | None, verdict: str = "ok") -> dict:
        return {"eng": "e", "transcript": "handler-1", "index": index, "line": 1, "tool": "exec",
                "args": {"command": "x"}, "verdict": verdict, "result": "", "result_sha": "s", "effects": [],
                "recorded": "none", "recorded_head": "", **({"commands": commands} if commands else {})}

    def run(name: str, rows: list[dict]):
        path = tmp_path / f"{name}.jsonl"
        path.write_text("".join(json.dumps(r) + "\n" for r in ({"meta": {"label": name}}, *rows)))
        return path

    counted = [row(0, {"named": 3, "unrowed": ["b", "a"]}), row(1, {"named": 2, "unrowed": ["a"]}),
               row(2, {"named": 5, "unrowed": ["skipped"]}, "SKIPPED tool x is not in the replay table"),
               row(3, None)]
    old, new = run("old", counted), run("new", counted)
    assert "command words no tool row names: 3 of 5 (60.0%), 2 distinct" in _summary(monkeypatch, capsys, tmp_path,
                                                                                     old, new)
    report = (tmp_path / "report.txt").read_text().splitlines()
    assert report[report.index("=== command words no tool row names: 3 of 5 (60.0%), 2 distinct ===") + 1] == "a 2, b 1"
    bare = run("bare", [row(0, None)])
    assert "command words no tool row names: not counted" in _summary(monkeypatch, capsys, tmp_path, bare, bare)
