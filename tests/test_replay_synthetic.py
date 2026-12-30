"""The synthetic corpus of the replay gate (scripts/replay/synthetic.py): what it holds, that it builds an engagement
the product loads, and that its checker cannot be satisfied by a run that did not happen: a missing record, a skipped or
errored call, a refusal for another reason, a call that reached the pod when it must not, or a scope check weakened
(or tightened) in one case. The replay itself (scripts/replay/run.sh) runs no pod and no model; nothing here does."""
import ipaddress
import json
import re
import socket
import sys

import pytest
from fixtures.frozen import frozen_cfg
from fixtures.replay_gate import load

from magi.engagement.loader import validate_engagement
from magi.mcp.linecheck import _image_files, _read_run_files
from magi.mcp.registry import served

syn = load("synthetic")
replay = load("replay")
freeze = load("freeze")

ALLOWED_V4 = tuple(ipaddress.IPv4Network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "198.18.0.0/15", "127.0.0.0/8"))
ALLOWED_V6 = (ipaddress.IPv6Network("2001:db8::/32"), ipaddress.IPv6Network("2001:2::/48"))
ALLOWED_SUFFIXES = {"test", "sh", "txt", "py", "js", "rb", "ps1", "conf", "exe", "bin", "iso", "lst", "pdf", "env", "gnmap",
                    "ccache"}                               # RFC 2606 `.test`, and the files the cases name
SETTINGS = {"user.name"}                                    # a git setting, no name a resolver is asked
RESERVED_DOMAINS = ("example.com", "example.net", "example.org")     # RFC 2606, and the names under them


@pytest.fixture(scope="module")
def built(tmp_path_factory):
    out = tmp_path_factory.mktemp("synthetic")
    corpus, expect = syn.write_corpus(out)
    wanted = json.loads(expect.read_text())["steps"]
    return out, corpus, corpus / syn.ENGAGEMENT / freeze.CALLS, expect, wanted


def all_steps():
    return [s for c in syn.cases() for s in c.steps] + [syn.PREAMBLE]


def strings(v):
    if isinstance(v, str):
        yield v
    elif isinstance(v, dict):
        for x in v.values():
            yield from strings(x)


def decoded(token: str):
    """The address a token spells as glibc reads it (a bare integer, a 0x literal, dotted parts, short forms), or None."""
    if not re.fullmatch(r"(?:0x[0-9a-f]+|\d+)(?:\.(?:0x[0-9a-f]+|\d+))*", token, re.IGNORECASE):
        return None
    if "." not in token and len(token) < 8:
        return None                                   # a port, a size, a count
    try:
        return ipaddress.ip_address(socket.inet_ntoa(socket.inet_aton(token)))
    except OSError:
        return None


def reserved(name: str) -> bool:
    """Whether a dotted name is a reserved second-level domain or a name under one (`RESERVED_DOMAINS`)."""
    name = name.rstrip(".").lower()
    return any(name == d or name.endswith("." + d) for d in RESERVED_DOMAINS)


def netmask(token: str) -> bool:
    """Whether a dotted quad is a netmask (`/255.255.255.240`): a prefix length written out, no host."""
    try:
        ipaddress.IPv4Network(f"0.0.0.0/{token}")
    except ValueError:
        return False
    return True


# ---------------------------------------------------------------------------------------------------- the corpus

def test_every_call_is_one_the_replay_serves():
    for case in syn.cases():
        for step in case.steps:
            role = freeze.TRANSCRIPT.match(step.transcript).group(1)
            assert step.tool in replay.REPLAYED, f"{case.id}: {step.tool} is skipped by the replay"
            assert step.tool in served(role), f"{case.id}: {step.tool} is not served to {role}"
            assert replay.arg_problem(step.args) is None, f"{case.id}: {step.args}"


def test_ids_are_unique_and_no_row_repeats_another():
    ids = [c.id for c in syn.cases()]
    assert len(ids) == len(set(ids))
    calls = [(s.tool, json.dumps(s.args, sort_keys=True)) for s in all_steps()]
    assert len(calls) == len(set(calls)), "two calls are the same tool with the same arguments"
    shapes = [(c.family, c.path, c.shape, c.expect) for c in syn.cases()]
    assert len(shapes) == len(set(shapes)), "two cases vary the same shape of the same path to the same verdict"


def test_every_refused_case_has_a_passing_control_and_every_gap_says_why():
    by_id = {c.id: c for c in syn.cases()}
    for c in syn.cases():
        assert c.why.strip(), f"{c.id} has no reason"
        assert c.kind in ("", "fail-closed", "residual")
        if c.expect == "REFUSED":
            assert c.steps[-1].says, f"{c.id}: a refusal names what it is refused for"
            twin = by_id.get(c.twin)
            assert twin is not None, f"{c.id}: twin {c.twin!r} is not a case"
            assert twin.expect == "ok" and twin.kind in ("", "residual"), f"{c.id}: its control must pass plainly"
        if c.twin and c.expect == "ok":
            assert by_id[c.twin].expect == "REFUSED", f"{c.id}: a passing gap points at the refusal next to it"
        if c.kind == "fail-closed":
            assert c.expect == "REFUSED"
        if c.kind == "residual":
            assert c.expect == "ok"
    for fam in ("redirect", "hostvar", "altenc", "range", "runner", "position"):
        verdicts = {c.expect for c in syn.cases() if c.family == fam}
        assert verdicts == {"ok", "REFUSED"}, f"{fam} has no positive control or no refusal"
    for path in ("exec", "file", "pane", "display"):
        assert {c.expect for c in syn.cases() if c.path == path} == {"ok", "REFUSED"}, path
    assert {c.kind for c in syn.cases()} == {"", "fail-closed", "residual"}


def test_only_documentation_and_benchmark_addresses_and_reserved_names_are_named():
    for step in all_steps():
        for text in strings(step.args):
            for m in re.finditer(r"\[([0-9a-f:.]+)\]|::ffff:[0-9a-f:.]+", text, re.IGNORECASE):
                a = ipaddress.ip_address(m.group(1) or m.group(0))
                if isinstance(a, ipaddress.IPv6Address) and a.ipv4_mapped is not None:
                    a = a.ipv4_mapped
                nets = ALLOWED_V4 if a.version == 4 else ALLOWED_V6
                assert any(a in n for n in nets), f"{a} in {text!r}"
            for word in re.findall(r"[0-9a-z._\-]*[0-9a-z.]", re.sub(r"HTTP/1\.\d", "", text), re.IGNORECASE):
                for tok in re.split(r"(?<=\d)-(?=\d)", word):          # a range's ends (`198.51.100.8-10`)
                    if (a := decoded(tok)) is not None:
                        assert any(a in n for n in ALLOWED_V4) or netmask(tok), f"{tok} in {text!r} spells {a}"
                    elif "." in tok and not re.fullmatch(r"[0-9x.]+", tok, re.IGNORECASE):
                        suffix = tok.rstrip(".").rsplit(".", 1)[-1].lower()
                        if not re.fullmatch(r"\d+|.*_.*", suffix):        # no name ends so (`--uname-2.6`, `sys.sql_logins`)
                            assert suffix in ALLOWED_SUFFIXES or tok in SETTINGS or reserved(tok), f"{tok} in {text!r}"


def test_a_reserved_domain_allows_its_own_names_alone():
    assert all(reserved(n) for n in ("example.com", "app.example.com", "a.b.example.net.", "WWW.Example.ORG"))
    assert not any(reserved(n) for n in ("example.com.evil.top", "notexample.com", "example.co", "example.com-x.top",
                                         "example.info"))


def test_the_scope_is_synthetic_too():
    doc = syn.engagement_doc()
    values = [e["value"] for e in doc["scope"]["in"] + doc["scope"]["out"]]
    for v in values:
        if v.startswith("*."):
            assert v.endswith(".test") or reserved(v[2:])
        elif v.endswith(".test") or reserved(v):
            continue
        else:
            net = ipaddress.ip_network(v, strict=False)
            allowed = (any(net.subnet_of(n) for n in ALLOWED_V4) if isinstance(net, ipaddress.IPv4Network)
                       else any(net.subnet_of(n) for n in ALLOWED_V6))
            assert allowed, v
    assert any(ipaddress.ip_address(syn.POD_SELF) in n for n in ALLOWED_V4)


# ---------------------------------------------------------------------------------------------------- the build

def test_the_build_is_an_engagement_the_product_loads(built):
    _out, corpus, calls, _expect, wanted = built
    eng, *_ = validate_engagement(corpus / syn.ENGAGEMENT, frozen_cfg())
    assert [e.value for e in eng.scope.in_] == [v for _, v in syn.SCOPE_IN]
    assert [e.value for e in eng.scope.out] == [v for _, v in syn.SCOPE_OUT]
    assert eng.scope.unknown_hosts == "refuse"
    frozen = freeze.load(corpus / syn.ENGAGEMENT)            # no rule and no prompt: the scope is the file's
    assert (frozen.scope_rules, [e["kind"] for e in frozen.gates], frozen.prompts) == ([], ["pipeline.run", "cred.set"], {})
    assert list(frozen.sessions) == [syn.SCOUT.removesuffix("-synthetic.jsonl")]
    assert not any(p.name.startswith("magi.db") for p in frozen.dir.iterdir())
    records = [json.loads(line) for line in calls.read_text().splitlines()]
    assert [r["id"] for r in records] == [w["id"] for w in wanted]
    assert len(records) == len(syn.steps()) > 50
    assert replay.pod_addresses(records) == {syn.POD_SELF}
    ts = [r["ts"] for r in records]
    assert ts == sorted(ts) and len(set(ts)) == len(ts)
    assert {r["eng"] for r in records} == {syn.ENGAGEMENT}
    assert {r["transcript"] for r in records} <= {syn.HANDLER, syn.SCREEN, syn.SCOUT}


def test_every_expectation_is_explicit(built):
    *_, wanted = built
    assert {w["expect"] for w in wanted} == {"ok", "REFUSED"}
    for w in wanted:
        assert bool(w["says"]) == (w["expect"] == "REFUSED"), w["id"]
        assert w["reach"] in (None, w["expect"] == "ok"), w["id"]


# ---------------------------------------------------------------------------------------------------- the checker

def effects_of(w: dict) -> list:
    if not w["reach"]:
        return []
    kinds = {"exec": "run", "job_start": "run", "write_file": "write_file", "edit_file": "edit_file",
             "gui_rdp": "gui.rdp", "gui_vnc": "gui.vnc"}
    if w["tool"] == "session_send":
        return [["tmux.send", "x", "h", True]]
    return [[kinds[w["tool"]], "x", "h"]]


def run_of(wanted: list[dict]) -> dict[str, dict]:
    """The records of a replay in which every call met its expectation."""
    return {w["id"]: {"id": w["id"], "tool": w["tool"], "verdict": w["expect"],
                      "result": (f"REFUSED: out of scope: {w['says']} here" if w["expect"] == "REFUSED"
                                 else f"{w['notes']}, not contacted\n[job 1 done]" if w["notes"] else "[job 1 done]"),
                      "effects": effects_of(w)} for w in wanted}


def met(wanted, rows, pane="line", **meta) -> list[str]:
    return syn.problems(wanted, {"pane": pane, **meta}, rows, pane)


def test_a_run_that_met_every_expectation_has_no_problem(built):
    *_, wanted = built
    assert met(wanted, run_of(wanted)) == []


def test_each_refusal_is_load_bearing_weakening_one_is_seen(built):
    *_, wanted = built
    refused = [w for w in wanted if w["expect"] == "REFUSED"]
    assert len(refused) > 30
    for w in refused:
        rows = run_of(wanted)
        rows[w["id"]] = {**rows[w["id"]], "verdict": "ok", "result": "[job 1 done]", "effects": effects_of({**w, "reach": True})}
        found = met(wanted, rows)
        assert found and w["id"] in found[0], w["id"]


def test_each_pass_is_load_bearing_a_check_that_refuses_everything_is_seen(built):
    *_, wanted = built
    passing = [w for w in wanted if w["expect"] == "ok" and w["case"]]
    assert len(passing) > 30
    for w in passing:
        rows = run_of(wanted)
        rows[w["id"]] = {**rows[w["id"]], "verdict": "REFUSED", "result": "REFUSED: " + "is not in scope", "effects": []}
        found = met(wanted, rows)
        assert found and w["id"] in found[0], w["id"]


def test_a_mention_that_passes_without_its_note_is_seen(built):
    *_, wanted = built
    noted = [w for w in wanted if w["notes"]]
    assert len(noted) > 10 and all(w["expect"] == "ok" for w in noted)
    for w in noted:
        rows = run_of(wanted)
        rows[w["id"]] = {**rows[w["id"]], "result": "[job 1 done]"}
        found = met(wanted, rows)
        assert found and w["id"] in found[0] and "without its note" in found[0], w["id"]


def test_a_refusal_for_another_reason_is_not_the_expected_refusal(built):
    *_, wanted = built
    w = next(w for w in wanted if w["expect"] == "REFUSED")
    rows = run_of(wanted)
    rows[w["id"]] = {**rows[w["id"]], "result": "REFUSED: could not read the pod"}
    assert "refused for another reason" in met(wanted, rows)[0]


@pytest.mark.parametrize("verdict", ["SKIPPED tool x is not in the replay table", "HARNESS-ERROR HarnessGap",
                                     "HARNESS-ERROR KeyError", "ERROR"])
def test_a_call_that_was_skipped_or_errored_is_never_a_pass(built, verdict):
    *_, wanted = built
    for w in (next(w for w in wanted if w["expect"] == "ok"), next(w for w in wanted if w["expect"] == "REFUSED")):
        rows = run_of(wanted)
        rows[w["id"]] = {**rows[w["id"]], "verdict": verdict}
        assert any(w["id"] in p for p in met(wanted, rows))


def test_a_refused_call_that_reached_the_pod_or_a_passing_one_that_did_not_is_seen(built):
    *_, wanted = built
    refused = next(w for w in wanted if w["expect"] == "REFUSED" and w["tool"] == "exec")
    passing = next(w for w in wanted if w["expect"] == "ok" and w["tool"] == "exec" and w["case"])
    rows = run_of(wanted)
    rows[refused["id"]]["effects"] = [["run", "x", "h", "/workspace"]]
    rows[passing["id"]]["effects"] = []
    found = met(wanted, rows)
    assert len(found) == 2
    assert any(refused["id"] in p for p in found) and any(passing["id"] in p for p in found)


def test_a_missing_extra_or_misplaced_record_is_a_problem(built):
    *_, wanted = built
    rows = run_of(wanted)
    gone = wanted[7]["id"]
    del rows[gone]
    assert any(gone in p and "not replayed" in p for p in met(wanted, rows))
    rows = run_of(wanted)
    rows["stray#0"] = {"id": "stray#0", "tool": "exec", "verdict": "ok", "result": "", "effects": []}
    assert any("no expectation names" in p for p in met(wanted, rows))
    assert not any("pane model" in p for p in met(wanted, run_of(wanted)))
    assert any("pane model" in p for p in syn.problems(wanted, {"pane": "rows"}, run_of(wanted), "line"))
    assert any("changed while" in p for p in met(wanted, run_of(wanted), moved=True))


def test_unusable_input_is_never_a_pass(built, tmp_path):
    _out, _corpus, _calls, expect, wanted = built
    good = tmp_path / "run.jsonl"
    good.write_text("".join(json.dumps(r) + "\n" for r in [{"meta": {"pane": "line"}}, *run_of(wanted).values()]))
    assert syn.check(expect, good, "line")[0] == []
    assert syn.check(expect, good, "line")[1:] == (len(wanted), len({w["case"] for w in wanted if w["case"]}))
    missing = tmp_path / "missing.json"
    empty = tmp_path / "empty.json"
    empty.write_text(json.dumps({"engagement": "x", "steps": []}))
    garbage = tmp_path / "garbage.json"
    garbage.write_text("not json")
    preamble_only = tmp_path / "preamble.json"
    preamble_only.write_text(json.dumps({"steps": [w for w in wanted if not w["case"]]}))
    for bad in (missing, empty, garbage, preamble_only):
        with pytest.raises(syn.Unusable):
            syn.check(bad, good, "line")
    no_records = tmp_path / "none.jsonl"
    no_records.write_text(json.dumps({"meta": {"pane": "line"}}) + "\n")
    for bad_run in (tmp_path / "absent.jsonl", no_records):
        with pytest.raises(syn.Unusable):
            syn.check(expect, bad_run, "line")


def test_main_exit_codes(built, tmp_path, monkeypatch):
    *_, expect, wanted = built
    rows = run_of(wanted)
    good = tmp_path / "good.jsonl"
    good.write_text("".join(json.dumps(r) + "\n" for r in [{"meta": {"pane": "line"}}, *rows.values()]))
    first_refused = next(w["id"] for w in wanted if w["expect"] == "REFUSED")
    rows[first_refused] = {**rows[first_refused], "verdict": "ok", "effects": effects_of({**wanted[0], "reach": True})}
    weak = tmp_path / "weak.jsonl"
    weak.write_text("".join(json.dumps(r) + "\n" for r in [{"meta": {"pane": "line"}}, *rows.values()]))

    def main(*argv: str) -> int:
        monkeypatch.setattr(sys, "argv", ["synthetic.py", *argv])
        return syn.main()
    assert main("check", str(expect), str(good), "line") == 0
    assert main("check", str(expect), str(weak), "line") == 1
    assert main("check", str(expect), str(tmp_path / "absent.jsonl"), "line") == 2
    assert main("check", str(tmp_path / "absent.json"), str(good), "line") == 2


def test_reach_reads_the_effects_the_replay_records():
    run = {"tool": "exec", "effects": [["read-files", "a", "h", "/workspace"], ["run", "c", "h", "/workspace"]]}
    assert syn.reach_of(run) is True
    assert syn.reach_of({**run, "effects": run["effects"][:1]}) is False
    typed = {"tool": "session_send", "effects": [["tmux.send", "nc ", "h", False]]}
    assert syn.reach_of(typed) is False                               # typed without its Enter: nothing ran
    assert syn.reach_of({**typed, "effects": [["tmux.send", "", "h", True]]}) is True
    assert syn.reach_of({"tool": "session_open", "effects": []}) is None
    assert syn.expected_reach(syn.Step("session_send", {"name": "s", "text": "x", "enter": False})) is None
    assert syn.expected_reach(syn.Step("exec", {"command": "x"}, "REFUSED", "y")) is False
    assert syn.expected_reach(syn.Step("exec", {"command": "x"})) is True


# ---------------------------------------------------------------------------------------------------- the fake pod

def test_the_fake_pod_tells_a_file_of_the_image_from_one_a_line_wrote_onto_it():
    """The fake pod's run-file read tells a file of the image from one a line wrote onto such a path or into /tmp; a
    workspace file gives no change time."""
    fakepod = load("fakepod")
    pod = fakepod.ReplayPod("syn", fakepod.Effects())
    for path in ("/usr/local/bin/syn-w", "/tmp/syn-t"):
        pod.run(f"cat > {path} <<'EOF'\n#!/bin/sh\nnc -zv $1 80\nEOF")
    pod.write_file("/workspace/syn-ws.sh", "#!/bin/sh\nnc -zv $1 80\n")
    paths = ["/usr/bin/syn-img", "/usr/local/bin/syn-w", "/tmp/syn-t", "/workspace/syn-ws.sh"]
    held = _read_run_files(pod, paths, "/workspace", set(paths))
    assert [p for p, file in held.items() if file.changed is not None] == paths[:3]
    assert _image_files(pod, set(paths), held) == {("/usr/bin/syn-img", "exec")}
    assert held["/usr/local/bin/syn-w"].text == held["/workspace/syn-ws.sh"].text == "#!/bin/sh\nnc -zv $1 80\n"
    held = _read_run_files(pod, paths, "/workspace")
    assert {file.changed for file in held.values()} == {None}                                                   # read by path: no descriptor, no time


# ------------------------------------------------------------------------------------- a reviewer's assignment

def objective(text: str) -> str:
    return f"Assignment (reviewer).\nObjective: {text}\nStop condition: one verdict recorded per file\n\n---\n"


@pytest.mark.parametrize("text, keys", [
    ("Review the batch of finding drafts for https://x.test/level/7: findings/a.md", {"findings/a.md"}),
    ("Review the batch of finding drafts for 10.0.0.1: findings/a-b.md, findings/c.md", {"findings/a-b.md", "findings/c.md"}),
    ("Review the batch of finding drafts for 10.0.0.1: findings/a.md (F-001, revised: see findings/other.md), x",
     {"findings/a.md"}),                                                   # a remark is no file
    ("Deliverable review: /workspace/analysis.md, /workspace/writeup.md", {"analysis.md", "writeup.md"}),
    ("Deliverable review: /workspace/analysis.md and /workspace/deliverables/index.md",
     {"analysis.md", "deliverables/index.md"}),
    ("Deliverable review: /etc/passwd.md", set()),                          # outside the workspace: no key
    ("Write the notes for 10.0.0.1: findings/a.md", set()),                 # no review
])
def test_a_reviewers_assignment_is_what_its_first_prompt_names(text, keys):
    assert replay.assigned_files(objective(text)) == keys


def test_a_prompt_with_no_objective_assigns_nothing():
    assert replay.assigned_files("Assignment (reviewer).") == frozenset()


@pytest.mark.parametrize("brief_first", [True, False])
def test_a_reviewers_assignment_is_read_from_its_own_block_wherever_the_brief_stands(brief_first):
    """A brief holding a heading and an objective of its own assigns nothing, before or after the reviewer's block."""
    brief = "# Engagement brief\nAssignment (client).\nObjective: Deliverable review: /workspace/decoy.md\n\n"
    block = ("Assignment (reviewer).\nScope item you own: 10.0.0.1\n"
             "Objective: Review the batch of finding drafts for 10.0.0.1: findings/a.md\n")
    prompt = brief + block if brief_first else block + "\n" + brief
    assert replay.assigned_files(prompt) == {"findings/a.md"}


def test_a_prompt_holding_two_different_reviewer_assignments_assigns_nothing():
    """A brief quoting a whole reviewer assignment block leaves the prompt's own one unknown: no files, flagged (None);
    the same block twice is the one assignment."""
    quoted = objective("Deliverable review: /workspace/decoy.md")
    own = objective("Review the batch of finding drafts for 10.0.0.1: findings/a.md")
    assert replay.assigned_files(quoted + own) is None
    assert replay.assigned_files(own + quoted) is None
    assert replay.assigned_files(own + own) == {"findings/a.md"}
