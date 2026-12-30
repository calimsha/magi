"""A row's pod work: it passes to each next handler session of the row and is reaped when the row ends."""

import asyncio

from fixtures.coordinator import (
    CLEAN,
    DELIV,
    SI,
    FakeRuntime,
    _clean_handler,
    calls_of,
    coordinator,
    handback,
    hold_target,
    lab,
    role_script,
    run_until,
    wids_of,
)
from fixtures.pod import FakePod

from magi.runtime.base import Usage

OTHER = "10.0.0.6"


def test_a_rows_pod_work_passes_to_each_next_handler_session_and_its_close_reaps_every_generation(tmp_path):
    """No session's end or stage change reaps: a `revshell` stays reachable to the next. The row's close reaps all in
    one reap while another row works on."""
    d = lab(tmp_path, hosts=(SI, OTHER))
    fx = FakePod(dict(DELIV))
    endings = [handback("stage one done", next_objective="stage two", next_stop_condition="done"),
               {"status": "retired", "usage": Usage(context_used=160_000, context_size=200_000)},
               {"status": "refusal", "error": "safeguards flagged this message"},
               CLEAN]

    def seen_reaps(ending):
        def answer(call):
            call["reaps_seen"] = len(fx.reaped)
            return ending
        return answer
    script, _ = role_script("handler", *map(seen_reaps, endings), base=_clean_handler,
                            when=lambda call: call["scope_item"] == SI)
    rt = FakeRuntime(script)
    held = hold_target(rt, OTHER)

    async def go() -> str:
        run = await run_until(coordinator(d, rt, pod=fx), lambda: fx.reaped)
        held.set()
        return await asyncio.wait_for(run, 20)
    assert asyncio.run(go()) == "done"
    handlers, wids = [x for x in calls_of(rt, "handler") if x["scope_item"] == SI], wids_of(rt, SI)
    assert len(handlers) == 4 and handlers[1]["resume"] is None and handlers[1]["objective"] == "stage two"
    assert [x["reaps_seen"] for x in handlers] == [0, 0, 0, 0]       # no session's end or stage change reaped anything
    assert [sorted(x.get("took_over_from", ["(not asked)"])) for x in handlers] == [sorted(wids[:n]) for n in range(4)]
    assert sorted(fx.reaped[0]) == sorted(wids)                       # the close: every generation, once
    assert not any({*wids} & {*t} for t in fx.reaped[1:])
