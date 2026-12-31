"""The declarations of the web's tagged views (`web/tabs`: `Reads`), held to what each view reads: a part of the
ledger or an input it reads and does not declare is an old page answered `304`."""
import dataclasses
import shutil
from collections import Counter
from pathlib import Path

import pytest
from fixtures import ledger_random as LR
from fixtures.coordinator import code_audit, lab
from fixtures.heartbeat import live_heartbeat, worker_status
from fixtures.ledger_seed import REPO, audited, seed, spawn
from fixtures.owed_ledgers import HAND, hand_ledger, random_ledger, scale_ledger
from fixtures.picked import picked_ledger
from fixtures.runtime import fake_hub  # noqa: F401  (autouse: an in-memory hub serves the tools)
from fixtures.view_reads import AGENT, POD, URLS, VIEWS, View, recorded

from magi.config.paths import harness_path
from magi.engagement import artifacts as AF
from magi.state import EventStore
from magi.state import changes as CH
from magi.state.lines import LINES
from magi.web.api.stream import changed, engagement_sources
from magi.web.context import WebContext
from magi.web.tabs import LEDGER, Fragment, Reads, TabView
from magi.web.tabs import console as RV


def _web(d: Path) -> WebContext:
    return WebContext(d.parents[1], harness_path())


def _asked(root: Path) -> Path:
    """An unattended client engagement holding what a view reads only when the ledger has it: an artifact, a settled
    facet, a ruled-out look, gates answered by waiting requests, a session with no live worker, a spend ceiling."""
    d = lab(root, hosts=("10.0.0.5", "10.0.0.6", "10.0.0.7"), mode="auto", type_="client")
    digest = AF.copy_in(d, "url-list", [URLS.encode()]).hash
    with EventStore(d) as s:
        seed(s, "10.0.0.5", "10.0.0.6", "10.0.0.7", "10.0.0.0/29")
        s.apply({"kind": "setting.set", "key": "budgets.max_cost_usd", "value": 5.0, "source": "operator"}, actor="operator")
        s.apply({"kind": "artifact.recorded", "hash": digest, "artifact_kind": "url-list", "size": len(URLS), "count": 2,
                 "name": "/workspace/recon/urls.txt", "source": "job j1: gau acme.test", "covers": ["acme.test"], "rules": 1})
        s.apply({"kind": "facet.open", "scope_item": "10.0.0.5", "declared": "ad-methodology/directory",
                 "subject": {"per": "domain", "key": "corp.example", "label": "corp.example"},
                 "closes": {"record": "directory"}, "title": "the directory", "phase": "recon", "do": "enumerate it",
                 "skill": "ad-methodology", "digest": "c" * 8})
        s.apply({"kind": "facet.open", "scope_item": "10.0.0.5", "declared": "ad-methodology/path",
                 "subject": {"per": "account", "key": "svc", "label": "svc"}, "closes": {"record": "chain-link"},
                 "title": "the way to svc", "phase": "recon", "do": "find the path", "skill": "ad-methodology", "digest": "d" * 8})
        s.apply({"kind": "facet.open", "scope_item": "10.0.0.0/29", "declared": "external-methodology/ext-web", "run": "ext-web",
                 "subject": {"per": "seed", "key": "", "label": "the seed"}, "closes": {"record": "run"},
                 "title": "the web endpoints probed", "phase": "recon", "do": "the harness runs it",
                 "skill": "external-methodology", "digest": "e" * 8})
        look = next(f["id"] for r in s.state["coverage"] if r["scope_item"] == "10.0.0.0/29" for f in r["facets"])
        s.apply({"kind": "facet.rule", "scope_item": "10.0.0.0/29",
                 "rule_out": [{"id": look, "why": "other", "reason": "not needed on this one"}]}, actor="operator")
        s.apply({"kind": "finding.lead", "title": "a way in", "scope_item": "10.0.0.6", "root_cause": "sqli",
                 "lead_from": "labs/v1 F-007", "severity": "high"}, actor="operator")
        spawn(s, "10.0.0.7", worker_id="worker:w7", session_id="sess-7")
        session = s.log.last_position(("handler.spawn",))
        for step, asked in (("a first step", {"kind": "steer", "scope_item": "10.0.0.6", "text": "go on"}),
                            ("a second step", {"kind": "journal", "category": "operator", "text": "noted"})):
            s.apply({"kind": "gate.open", "scope_item": "10.0.0.6", "gate_kind": "state-change", "next_step": step,
                     "facts": {"finding": "F-001"}})
            s.apply({"kind": "request", **({"on": s.head()[1]} if asked["kind"] == "steer" else {"spawn": session}), "events": [
                asked, {"kind": "gate.decide", "scope_item": "10.0.0.6", "next_step": step, "status": "approved"}]},
                actor="operator")
    return d


def _landed(root: Path) -> Path:
    d = code_audit(root)
    with EventStore(d) as s:
        audited(s, REPO)
        s.apply({"kind": "coverage.scouted", "scope_item": REPO, "proposed": {"path-handling": "path sinks: 2"}},
                actor="coordinator")
    return d


@pytest.fixture(scope="module")
def ledgers(tmp_path_factory) -> list[Path]:
    """The scale tests' engagement, random ones of a client and of labs, a code audit, one with picked leads and the
    hand-made ones, each with no run and with a run live on its first row."""
    root = tmp_path_factory.mktemp("views")
    idle = [_asked(root / "asked" / "x"), random_ledger(root / "client" / "x", 1), scale_ledger(root / "scale"), _landed(root / "audit"),
            picked_ledger(root / "picked"),
            *(random_ledger(root / f"lab{n}" / "x", n, type_="lab") for n in (2, 4)),
            *(hand_ledger(root / "hand" / name, name) for name in HAND)]
    live = []
    for n, d in enumerate(idle):
        live.append(shutil.copytree(d, root / f"live{n}" / "labs" / d.name))
        with EventStore(d) as s:
            row = s.state["coverage"][0]["scope_item"]
        # it ticks an hour from now: however long the tests of this file take, the run stays live
        live_heartbeat(live[-1], "running", age_s=-3600, running=(row,), worker_status={f"handler:{row}": worker_status()},
                       notices=["a notice"], awaiting=[row], phase="working", pid=1, host="h")
    return [*idle, *live]


@pytest.mark.parametrize("name", VIEWS)
def test_a_view_declares_everything_it_reads(ledgers, name):
    for d in ledgers:
        assert recorded(_web(d), d, VIEWS[name]) == (set(), set()), d


def _without(reads: Reads, *, part: str | None = None, history: str | None = None, given: str | None = None) -> Reads:
    return dataclasses.replace(reads, parts=reads.parts - {part}, histories=reads.histories - {history},
                               inputs={k: of for k, of in reads.inputs.items() if k != given})


def test_a_part_a_history_or_an_input_left_out_is_found(ledgers):
    """Guards the check itself: a declaration test would otherwise pass on a view it does not see read."""
    d = ledgers[-1]

    def left(**out: str) -> tuple[set[str], set[str]]:
        return recorded(_web(d), d, View(fragment=Fragment(RV.build, _without(RV.OVERVIEW, **out))))
    assert left(part="goals") == ({"goals"}, set()) and left(history=LINES) == ({LINES}, set())
    assert "run phase" in left(given="run")[1]
    assert {Path(f.removeprefix("file ")).name for f in left(given="settings")[1]} == {"engagement.yaml", "harness.yaml"}

    def head(v: TabView, out: dict) -> None:
        out.update(at=v.st.state["last_seq"], pod=v.actions(slugs=("pod-remove",)))
    parts, others = recorded(_web(d), d, View(fragment=Fragment(head, Reads(frozenset({"engagement"})))))
    assert parts == {"last_seq"} and {POD, AGENT} <= others


@pytest.mark.parametrize("name", ["accounts", "attempts", "cleanup", "coverage", "cred_approvals", "dead_ends",
                                  "finish", "goals", "goals_met", "run.end", "scope", "session_reads",
                                  "steers", "target_memory"])
def test_every_part_of_the_run_view_is_one_it_reads(ledgers, name):
    """The other side: a name declared for nothing sends the whole run view again at each write of it."""
    without = View(fragment=Fragment(RV.build, _without(RV.OVERVIEW, part=name)))
    assert any(name in recorded(_web(d), d, without)[0] for d in ledgers)


def test_a_name_the_feed_does_not_publish_is_refused_as_it_is_declared():
    with pytest.raises(ValueError, match="coverages"):
        Reads(frozenset({"coverages"}))
    with pytest.raises(ValueError, match="gate"):
        Reads(frozenset(), frozenset({"gate"}))


def test_a_position_is_the_last_touch_the_feed_holds_under_every_part_of_that_name(ledgers):
    for d in ledgers:
        with EventStore(d, readonly=True) as s:
            ch = s.changes((s.ledger_id, 0, s.head()[2]))
            touched = [*ch.kinds.items(), *ch.projections.items(),
                       *((name, max(keys.values())) for name, keys in ch.parts.items() if keys)]
            assert not ch.whole and {name for name, _ in touched} | ch.parts.keys() <= CH.names()
            at = s.positions(CH.names())
            whole = {name for name, keys in ch.parts.items() if keys is None}
            assert {n: at[n] for n, _ in touched if n not in whole} == {
                n: max(seq for m, seq in touched if m == n) for n, _ in touched if n not in whole}
            assert all(at[n] > 0 for n in whole) and at.keys() == CH.names()


def test_a_view_whose_version_stands_is_the_view_it_was_and_one_that_moved_is_named(tmp_path):
    """Random records, one at a time: a body that changed under a version that did not, or whose stream named nothing
    the view is asked again on, is a page left on an old state."""
    d = lab(tmp_path / "labs", hosts=LR.ROWS, mode="supervised")
    web, stood, moved = _web(d), Counter[str](), Counter[str]()
    shown: dict[str, tuple[str | None, dict]] = {}
    sampled = engagement_sources(web, d.parent.name, d.name)
    with EventStore(d) as s:
        def each(_ev, _actor, applied: bool) -> None:
            nonlocal sampled
            if not applied:
                return
            sampled, before = engagement_sources(web, d.parent.name, d.name), sampled
            told = {*changed(before, sampled)}
            for name, view in VIEWS.items():
                with s.pinned():
                    version, body = view.version(view.of(web, d, s)), view.build(view.of(web, d, s))
                was = shown.get(name)
                if was is not None and was[0] == version:
                    assert was[1] == body, name
                    stood[name] += 1
                elif was is not None:
                    assert told & {*view.reads(view.of(web, d, s)).sources, LEDGER}, name
                    moved[name] += 1
                shown[name] = version, body
        LR.random_run(s, 11, 60, each, facets=True, resumes=True, others=True)
        for to in LR.ROWS[:2]:                          # no random run links the chain
            each(s.apply({"kind": "chainlink", "from": "internet", "to": to, "via": "a leaked key"}, actor="operator"), "operator", True)
    assert moved.keys() == VIEWS.keys()
    assert stood.keys() >= VIEWS.keys() - {"activity events", "fragment events", "fragment event"}


def test_a_journal_entry_moves_the_history_of_the_lines_only_when_it_is_one(tmp_path):
    d = lab(tmp_path / "labs")
    lines = Reads(frozenset(), frozenset({LINES}))
    with EventStore(d) as s:
        def after(category: str) -> tuple[int, str]:
            s.apply({"kind": "journal", "category": category, "text": "said"}, actor="coordinator")
            return s.positions({LINES})[LINES], lines.version(TabView(_web(d), "labs", d.name, d, s))
        (was, first), (at, quiet), (_, said) = after("operator"), after("run"), after("operator")
    assert at > was and quiet == first and said != quiet
