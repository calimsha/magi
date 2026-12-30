"""What a fresh handler session on a row is told of the steps its gates denied (`state.gates.History.denial_brief`):
each gate of the row its gate events left denied, a closed one included, newest first by the time it was denied, each
step as written and bounded; nothing of an approval, nothing of the run's own gates."""
import itertools

from fixtures.accounts import CredRig
from fixtures.gate_rig import SI
from fixtures.ledger_seed import gate_decide, gate_open, mk, seed

from magi.state import gate_ask as GA
from magi.state import gates as GT
from magi.state import store


def _a_minute_apart(monkeypatch) -> None:
    """Stamp each write a minute after the one before (the store stamps whole seconds), so a line's time names the one
    event it was read from."""
    minutes = itertools.count()
    monkeypatch.setattr(store, "utc_stamp", lambda: f"2026-12-04T10:{next(minutes):02d}:00Z")


def _brief(s, si: str = "h1") -> str:
    """What a session on row `si` is told of its denials, on an engagement that gates no secrets."""
    return GT.recorded(s, lambda h: h.denial_brief(s.state, si))


def _listed(brief: str, marks: list[str]) -> list[int]:
    """Which of `marks` each line of `brief` names, in the brief's order."""
    return [n for ln in brief.splitlines() for n, mark in enumerate(marks) if mark in ln]


def test_what_a_standing_denial_came_to_keeps_the_denials_time_and_place(tmp_path, monkeypatch):
    """A denial recorded again with what it came to is no new one: it keeps its time and place, and pushes no newer denial
    off the list."""
    _a_minute_apart(monkeypatch)
    s = mk(tmp_path, mode="supervised")
    seed(s, "h1")
    marks = [f"tried-{n}-" for n in range(GT.BRIEF_DENIALS + 1)]
    for mark in marks:
        gate_open(s, "h1", mark)
        gate_decide(s, "h1", "denied", mark, actor="operator")
    for mark in (marks[0], marks[2]):                          # the oldest, past the list, and a listed one
        gate_decide(s, "h1", "denied", mark, outcome="nothing installed")
    brief = _brief(s)
    assert _listed(brief, marks) == list(reversed(range(1, len(marks))))
    denied_at = next(e["ts"] for e in s.log.events(kinds=GT.EVENTS)
                     if e["kind"] == "gate.decide" and e.get("next_step") == marks[2])
    assert denied_at in next(ln for ln in brief.splitlines() if marks[2] in ln)


def test_a_denied_step_is_shown_as_written_on_one_line_its_line_breaks_spelled_out(tmp_path):
    """A step keeps every space it was written with, so it never reads as the spelling of another step; each line
    break is spelled out, keeping each denial on one line, and the cap counts what is spelled out."""
    s = mk(tmp_path, mode="supervised")
    seed(s, "h1")
    for step in ("route east  west", "first line\nsecond line", "\n" * 200 + "end"):
        gate_open(s, "h1", step)
        gate_decide(s, "h1", "denied", step, actor="operator")
    lines = _brief(s).splitlines()
    assert len(lines) == 4 and any("route east  west" in ln for ln in lines)
    assert any("first line\\nsecond line" in ln for ln in lines) and max(map(len, lines)) < GT.BRIEF_CHARS + 80


def test_a_step_holding_a_line_break_and_one_holding_its_spelling_read_apart_within_the_cap(tmp_path, monkeypatch):
    """A step with a real line break and a step with the two characters that spell one never read alike: each
    backslash a step holds is doubled before its line breaks are spelled out, and the cap counts both."""
    monkeypatch.setattr(store, "utc_stamp", lambda: "2026-12-04T10:00:00Z")      # the lines differ by step alone
    s = mk(tmp_path, mode="supervised")
    seed(s, "h1")
    for step in ("printf 'a\nb'", "printf 'a\\nb'", "\\" * 150 + "\n" * 100):
        gate_open(s, "h1", step)
        gate_decide(s, "h1", "denied", step, actor="operator")
    lines = _brief(s).splitlines()
    assert len(lines) == 4 and lines[2] != lines[3] and max(map(len, lines)) < GT.BRIEF_CHARS + 80


def test_a_denial_the_operator_lifted_is_listed_no_more_and_one_that_still_bars_something_is(tmp_path):
    """A lifted denial leaves the brief; a gate that denied that burst and another, or an endpoint, still bars something
    and stays."""
    s = mk(tmp_path, mode="supervised")
    seed(s, "h1")
    for step, facts in (("sweep login", {"burst": ["/login"]}),
                        ("sweep both", {"burst": ["/login", "/admin"]}),
                        ("sweep login and reset the service", {"burst": ["/login"], "endpoint": ["10.0.0.5:443"]})):
        gate_open(s, "h1", step, facts=facts, actor="operator")
        gate_decide(s, "h1", "denied", step, actor="operator")
    gate = {"handler": "h1", "kind": "state-change", "next_step": "sweep login", "facts": {"burst": ["/login"]}}
    s.apply_many(GA.overruling(gate, 1, "approved", {"burst": ["/login"]}, None), actor="operator")
    brief = _brief(s)
    assert _listed(brief, ["sweep both", "reset the service"]) == [1, 0] and len(brief.splitlines()) == 3


def test_a_credentials_denial_is_listed_until_its_row_reads_approved_whoever_gave_it(tmp_path):
    """The gate policy denied the use of two keys and the operator that of a third. He allows the third again by its
    opening and a pass approves the first: their lines leave the brief, and the second's stays, its key undecided."""
    s = mk(tmp_path, mode="supervised")
    seed(s, "h1")
    refs = [f"loot/{n}.key" for n in ("first", "second", "third")]
    for ref in refs:
        s.apply({"kind": "cred.set", "cred": ref, "type": "ssh-key", "found_on": "h1"})
        gate_open(s, "h1", f"use {ref}", "cred-use", facts={"cred": ref})
        gate_decide(s, "h1", "denied", f"use {ref}", actor="operator" if ref == refs[2] else None)
    s.apply(GA.cred_set("cred-use", refs[2], "denied"), actor="operator")

    def listed() -> list[int]:
        return _listed(_brief(s), refs)
    assert listed() == [2, 1, 0]
    s.apply(GA.cred_set("cred-use", refs[0], "approved"))
    [(at, gate)] = [(n, g) for n, g in GT.recorded(s, lambda h: h.decisions("denied")) if g["facts"]["cred"] == refs[2]]
    s.apply_many(GA.overruling(gate, at, "approved", {"cred": [refs[2]]}, None), actor="operator")
    assert listed() == [1]


def test_a_check_denied_on_two_hosts_and_allowed_again_from_one_leaves_the_brief_of_both(tmp_path):
    s, check = mk(tmp_path, mode="supervised"), GA.check_value("a" * 64, "https://h1.example")
    seed(s, "h1", "h2")
    for si in ("h1", "h2"):
        s.apply(GA.gate(GT.CHECK, si, "check export-open on https://h1.example", check=[check], template="export-open"))
    for si in ("h1", "h2"):
        gate_decide(s, si, "denied", actor="operator")
    assert _brief(s) and _brief(s, "h2")
    [(at, gate)] = GT.recorded(s, lambda h: h.decisions("denied", "h2"))
    s.apply_many(GA.overruling(gate, at, "approved", {GT.CHECK: [check]}, None), actor="operator")
    assert _brief(s, "h2") == _brief(s) == ""


def test_a_decision_of_a_credential_the_operator_turned_before_a_session_read_it_is_told_as_he_turned_it(tmp_path):
    """A key's gate decided twice before any session read it is told by the last decision alone, without the note on the
    first."""
    rig = CredRig(tmp_path)
    try:
        call = rig.tools()
        for first, then, says, not_says in (("deny", "approve", "APPROVED", "barred"),
                                            ("approve", "deny", "Denied by another decision", "Every row may use")):
            ref = f"loot/{first}.key"
            rig.record(call, ref)
            assert not rig.runs(call, f"ssh -i {ref} root@{SI} id")
            [gate] = rig.gates("cred-use")
            rig.operator(first, step=gate["next_step"], note="on second thought")
            rig.operator(then, opening=rig.openings()[-1])
            told = rig.tools(reads=True)("skill_list")
            assert says in told and not_says not in told and "on second thought" not in told, told
            assert rig.gates() == []
    finally:
        rig.close()


def test_the_runs_own_gates_are_no_rows_denials(tmp_path):
    """A session on the `coordinator` handler, as a standalone one can be, is told nothing of the run's own denied
    gates."""
    s = mk(tmp_path, mode="supervised")
    toolchain = "install toolchain-go for repo-a"
    gate_open(s, "coordinator", toolchain, "operator", ask="tool",
              facts={"tool": "toolchain-go", GT.TOOLCHAIN_FOR: "repo-a"})
    gate_decide(s, "coordinator", "denied", toolchain, actor="operator", note="no Go on this engagement")
    gate_open(s, "coordinator", "raise the cost ceiling to $20", "budget")
    gate_decide(s, "coordinator", "denied", "raise the cost ceiling to $20", actor="operator")
    assert _brief(s, "coordinator") == ""


def test_however_many_and_however_long_a_rows_denials_the_newest_few_are_listed_each_cut(tmp_path):
    """However many and long the denials, the newest BRIEF_DENIALS are listed, newest first, one short line each, so the
    section stays in sight above the objective."""
    s = mk(tmp_path, mode="supervised")
    seed(s, "h1")
    marks = [f"tried-{n}-" for n in range(GT.BRIEF_DENIALS + 2)]
    for mark in marks:
        gate_open(s, "h1", mark + "\n" + "x" * 5000)
        gate_decide(s, "h1", "denied", mark + "\n" + "x" * 5000, actor="operator", note="why:\n\n  " + "y" * 5000)
    brief = _brief(s)
    lines = brief.splitlines()
    assert _listed(brief, marks) == list(reversed(range(2, len(marks))))
    assert len(lines) == GT.BRIEF_DENIALS + 2                   # the head, a line per denial listed, the rest's count
    assert max(map(len, lines)) < 2 * GT.BRIEF_CHARS + 100
