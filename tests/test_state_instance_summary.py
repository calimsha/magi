"""The summary a finding's row keeps of its instances (`instance_summary`) is left by the fold that changed them, a
field at a time (`findings.instance_added`, `findings.editing`), and is what `findings.summarize` says of the
instances that result."""
import random

import pytest
from fixtures.ledger_seed import finding_event, mk, seed

from magi.state import findings as F
from magi.state import models as M

HOSTS = ("10.0.0.5", "10.0.0.6")


def _rows(s) -> dict[str, list[dict]]:
    """Every finding's instances, by finding, as the table holds them."""
    return s.instances.every()


def check_summaries(s) -> None:
    """Each finding's row says of its instances what `summarize` says of them."""
    held = _rows(s)
    for f in s.state["findings"]:
        assert f.get("instance_summary") == F.summarize(held.get(f["id"], [])), f["id"]


ROWS = ("a", "b", "c", "d", "e", None)
SENTENCES = ("", "", "what the proof showed first", "what the proof showed second")


def _instance_record(rnd: random.Random, id_: str, *, instance: bool = True) -> dict:
    """An instance (or an entry point of one) as a fold may leave it: any status, row, proof grade and note, sentence
    observed, fix site and finding folded in."""
    rec: dict = {"id": id_, "draft": f"findings/{id_}.md", "artifact": "evidence/x.txt", "severity": "high",
                 "status": rnd.choice(("pending", "holds", "holds", "detached"))}
    if row := rnd.choice(ROWS):
        rec["scope_item"] = row
    _proof(rnd, rec)
    if instance:
        if site := rnd.choice((None, "s1", "s2", "s3")):
            rec["site"] = site
        if was := rnd.choice((None, None, "F-002", "F-003", "F-003.1", "")):
            rec["merged_from"] = was
    return rec


def _proof(rnd: random.Random, rec: dict) -> None:
    """`rec` cites a proof as checked, claimed or not at all, with a grade, a note, a sentence and a claim check."""
    for key in ("proof", "proof_state"):
        rec.pop(key, None)
    if rnd.random() < 0.15:
        return
    rec["proof_state"] = rnd.choice(("checked", "checked", "claimed"))
    rec["proof"] = {"kind": "evidence_file", "ref": "evidence/x.txt", "marker": "MARKER", **(
        {"grade": rnd.choice(M.PROOF_SHOWS)} if rec["proof_state"] == "checked" else {}), **(
        {"note": rnd.choice(("n1", "n2", ""))} if rnd.random() < 0.7 else {}), **(
        {"observed": o} if (o := rnd.choice(SENTENCES)) else {}), **(
        {"reviewed": {"claim": "overstated", **({"grade": rnd.choice(M.PROOF_SHOWS)} if rnd.random() < 0.5 else {}),
                      **({"observed": rnd.choice(SENTENCES[2:])} if rnd.random() < 0.5 else {})}}
        if rnd.random() < 0.25 else {})}


@pytest.mark.parametrize("seed", range(40))
def test_a_summary_follows_any_record_added_or_changed_at_any_place_among_a_findings_instances(seed):
    """The entry points of the finding's own draft stay out of the summary; those of an instance count."""
    rnd = random.Random(seed)
    f: dict = {"id": "F-001", "severity": "high"}
    own = f["entry_points"] = []
    for step in range(120):
        instances = f.setdefault("instances", [])
        records = [(i, None) for i in instances] + [(e, i) for i in instances for e in F.entry_points(i)]
        roll = rnd.random()
        if roll < 0.3 or not instances:
            inst = _instance_record(rnd, f"F-001.{len(instances) + 1}")
            instances.append(inst)
            F.instance_added(f, inst)
        elif roll < 0.4:
            parent = rnd.choice([*instances, f])
            entry = _instance_record(rnd, f"{parent['id']}.e{len(F.entry_points(parent)) + 1}", instance=False)
            parent.setdefault("entry_points", []).append(entry)
            F.instance_added(f, entry, parent)
        else:
            rec, parent = rnd.choice([*records, (own[0], f)] if own else records)
            with F.editing(f, rec, parent):
                match rnd.randrange(5):
                    case 0:
                        rec["status"] = rnd.choice(("pending", "holds", "detached"))
                    case 1:
                        _proof(rnd, rec)
                    case 2:
                        rec["scope_item"] = rnd.choice(ROWS[:-1])
                    case 3 if parent is None:
                        rec["site"] = rnd.choice(("s1", "s2", "s3"))
                    case 4 if parent is None:
                        rec["merged_from"] = rnd.choice(("F-002", "F-003", "F-004"))
                    case _:
                        rec["status"] = "holds"
        assert f.get("instance_summary") == F.summarize(f["instances"]), step


def test_a_draft_detached_from_a_finding_is_filed_under_the_next_finding_of_its_flaw_with_its_instances_loaded(tmp_path):
    """The store loads the next finding's instances for the record, so its summary follows the new one and the
    snapshot equals a replay."""
    s = mk(tmp_path)
    row = HOSTS[0]
    seed(s, row)
    s.apply(finding_event(row, "first", "rc-a"))
    for n in range(1, 5):
        s.apply(finding_event(row, f"d{n}", "rc-a"))
        s.apply({"kind": "finding.review", "id": f"F-001.{n}", "verdict": "detach"})
        s.apply(finding_event(row, f"d{n}", "rc-a"))
    assert [f["id"] for f in s.state["findings"]] == ["F-001", "F-002"]
    assert s.state["findings"][1]["instance_summary"]["n"] == {"pending": 3}
    check_summaries(s)
    assert s.verify()
