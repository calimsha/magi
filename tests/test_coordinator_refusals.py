"""Refused slices: a handler session a model refuses runs its stage again on the chain's next family as one
`fallback` hop, and its row and the views say where the slice went."""

import pytest
from fixtures.coordinator import (
    CFG,
    CLEAN,
    SI,
    handback,
    handler_script,
    lab,
    run_to_end,
)
from fixtures.ledger_seed import hops_of, on_a_line, row_of
from fixtures.runtime import (
    fake_hub,  # noqa: F401  (autouse: run_worker serves its MCP from an in-memory hub)
)

from magi.state import EventStore
from magi.state.metrics import metrics
from magi.state.rows import notes_files
from magi.state.views import viewed

STOPPED = {"status": "refusal", "error": "safeguards flagged this message"}


def _reported(**fields) -> dict:
    """A handler's answer whose hand-back reports a refusal, with `fields`."""
    return handback("the classifier objected to the payload step", guardrail_blocked=True,
                    notes="the classifier objected to the payload step", **fields)


def _fallbacks(d) -> list[tuple]:
    return [(h["from_binding"], h["binding"], h.get("scope_item"), h["reason"]) for h in hops_of(d, "fallback")]


@pytest.mark.parametrize("refusal", [STOPPED, _reported(coverage_verdict="clean", next_objective="write up the foothold",
                                                        next_stop_condition="written")],
                         ids=["stopped", "reported in the hand-back"])
def test_a_refused_slice_runs_again_on_the_next_family_as_one_fallback_hop_and_its_row_says_where_it_went(tmp_path,
                                                                                                         refusal):
    """Nothing the refused session said reaches the retry, and the row closes with the retry's verdict."""
    d = lab(tmp_path)
    script, calls = handler_script(refusal, CLEAN)
    assert run_to_end(d, script) == "done"
    first, again = calls
    assert (first["binding"], again["binding"]) == ("glm", "mistral-large")
    assert again["objective"] == first["objective"] and again["resume"] is None
    assert "classifier" not in again["extra"] + again["first"]
    assert _fallbacks(d) == [("glm", "mistral-large", SI, "handler: refusal")]
    st = EventStore(d)
    assert metrics(st)["hops"]["fallback"] == 1
    [block] = st.state["guardrail_blocks"]
    assert (block["agent"], block["scope_item"], block["model"]) == ("handler", SI, CFG["bindings"]["glm"]["model"])
    row = row_of(d)
    assert row["refusals"] == [{"on": "glm", "to": "mistral-large"}]
    assert (row["state"], row["verdict"]) == ("covered", "clean")
    for lens in ("planner-brief", "brief", "debrief"):
        assert on_a_line(viewed(st, lens), SI, "on glm, run again on mistral-large"), lens
    assert st.verify()


@pytest.mark.parametrize(("si", "files"), [
    ("10.0.0.5", ("handlers/10.0.0.5-notes.md",)),
    ("10.0.0.5#web-authz", ("handlers/10.0.0.5#web-authz-notes.md",)),
    ("10.0.0.5:8443", ("handlers/10.0.0.5:8443-notes.md", "handlers/10.0.0.5_8443-notes.md")),
    ("https://app.box.htb/", ("handlers/https___app.box.htb_-notes.md",)),
])
def test_a_rows_notes_file_is_named_by_its_scope_item_never_below_another_directory(si, files):
    assert notes_files(si) == files
