"""The hot paths' growth budgets (see conftest.py): one test per path, the work counted at 1x and at 4x. README.md lists
the linear costs they allow."""
from collections.abc import Callable
from dataclasses import dataclass, field

import pytest
import scale_paths as SP
from scale_pins import PINNED, PINS
from scale_seed import NAMED
from scale_state import LOWER, RESULTS, SCALES

RATIO = 4.5          # linear (4x) plus slack
FLAT = 1.2           # the same work at 4x as at 1x
SLACK = {RATIO: 4, FLAT: 2}      # units added to a budget so a count of a few units is not held to a ratio

# an event applied reads no event, copies no snapshot and does the same work however large the ledger is
EVENT = {"events": 0, "copies": 0}
# a worker's tool-call check reads no event and copies no snapshot, and compiles no pattern a call before it did
CHECK = {"events": 0, "copies": 0, "regex_compiled": 0}
# a tick, a lens, a web read, a planner's read and an admission read no part of the log whole (ADR-0034)
LOG = {"events": 0}


@dataclass
class Spec:
    builder: Callable[[SP.Env], SP.Path_]
    budget: float = RATIO
    ceilings: dict[str, int] = field(default_factory=dict)
    named: bool = False      # measured on the ledger of the hosts scope.in names, every loop of magi's code counted

    @property
    def name(self) -> str:
        return ("named_" if self.named else "") + self.builder.__name__


def event(builder) -> Spec:
    return Spec(builder, FLAT, EVENT)


def named(builder, ceilings: dict[str, int] | None = None) -> Spec:
    return Spec(builder, RATIO, ceilings or {}, named=True)


ONCE = {"members_read": NAMED * SCALES[-1]}      # a read walks the scope for the named hosts once, whatever it asks of them

SPECS = [
    event(SP.apply_map_upsert_host_new), event(SP.apply_map_upsert_host_existing), event(SP.apply_inventory_upsert),
    event(SP.apply_coverage_seed), event(SP.apply_coverage_close), event(SP.apply_coverage_close_bound),
    event(SP.apply_coverage_review_bound), event(SP.apply_finding_add_new),
    event(SP.apply_finding_add_instance),
    event(SP.apply_gate_open), event(SP.apply_gate_decide), event(SP.apply_gate_use),
    event(SP.apply_cred_set_new), event(SP.apply_cred_set_existing),
    event(SP.apply_handler_spawn), event(SP.apply_handler_return),
    event(SP.apply_handler_resume), event(SP.apply_coverage_decompose),
    event(SP.apply_journal), event(SP.apply_steer), event(SP.apply_attempt),
    Spec(SP.coordinator_tick_free_slots),
    Spec(SP.coordinator_construct),
    Spec(SP.coordinator_tick, FLAT,
         {"facts_scanned": 0, "hosts_visited": 0, "names_indexed": 0, "decoded": 0, **LOG}),
    Spec(SP.coordinator_tick_whole),
    Spec(SP.coordinator_tick_after_map_write,
         ceilings={"hosts_visited": 3, "decoded": 0, "facts_scanned": 0, "memo_builds": 0}),
    Spec(SP.lens("planner-chain"), ceilings=LOG),
    Spec(SP.lens("rehydrate"), ceilings=LOG),
    Spec(SP.lens("next"), ceilings=LOG),
    Spec(SP.lens("debrief"), ceilings=LOG),
    Spec(SP.planner_snapshot),
    # a row's leads are read once per read, not by a walk of every finding per row
    Spec(SP.plan_read, ceilings=LOG),
    Spec(SP.planner_read, ceilings=LOG),
    Spec(SP.spawn_brief), Spec(SP.admit_spawn, FLAT),
    Spec(SP.admit_resume, FLAT, LOG),
    Spec(SP.worker_context, FLAT),
    Spec(SP.check_scope_plain, FLAT, CHECK), Spec(SP.check_scope_names_credential, FLAT, CHECK),
    # what a line costs grows with its own length, never with that length squared
    Spec(SP.check_scope_long_script), Spec(SP.check_scope_long_command), Spec(SP.check_scope_long_pipe),
    Spec(SP.guard_bulk_delete, FLAT, LOG),
    Spec(SP.evidence_of_row, FLAT),
    Spec(SP.web_get("{eng}/targets"), ceilings=LOG),
    Spec(SP.web_get("{eng}/actions"), ceilings=LOG),
    Spec(SP.web_get("/api/inbox"), ceilings=LOG),
    Spec(SP.web_get("/api/engagements"), ceilings=LOG),
    Spec(SP.web_get("{eng}"), ceilings=LOG),
    Spec(SP.web_get("{eng}/tabs/console"), ceilings=LOG),
    Spec(SP.web_get("{eng}/frags/events"), ceilings=LOG),
    Spec(SP.stream_sample),
    named(SP.seeding, LOG), named(SP.coordinator_construct), named(SP.coordinator_tick, LOG),
    named(SP.coordinator_tick_whole), named(SP.driver_asked, {**ONCE, **LOG}),
    named(SP.pipeline_inputs),
    # a list read again builds no memo, and neither reads the log whole
    named(SP.ranking, {"memo_builds": 0, **LOG}), named(SP.ranking_after_map_write, LOG),
    # a cold one asks where scope.in named each host, as `recon` does
    named(SP.ranking_cold, ONCE), named(SP.waiting, {**ONCE, **LOG}),
    named(SP.lens("planner-chain"), {**ONCE, **LOG}), named(SP.checkpoint_lens, {**ONCE, **LOG}),
    Spec(SP.rights_of_a_row, FLAT, LOG, named=True), Spec(SP.uses_of_a_session, FLAT, LOG, named=True), named(SP.rights_of_every_row, LOG),
    Spec(SP.login_counted_and_written, FLAT, LOG, named=True), named(SP.logins_of_a_long_text),
    Spec(SP.checklist_scan_after_a_login), named(SP.ranking_after_logins, LOG), named(SP.planner_lens_after_logins, LOG),
    Spec(SP.waits_after_a_login, FLAT, LOG), Spec(SP.waits_after_a_map_write, FLAT, LOG), Spec(SP.waits_whole, ceilings=LOG),
    # no LOG ceiling: these two read where scope.in named each host from the log, one event a host
    named(SP.recon, ONCE), named(SP.inventory_document, ONCE),
]


def counts(one, four, k: str) -> str:
    """Count `k` at 1x and at 4x and, for display only, its 4x/1x ratio."""
    grown = f" (x{four[k] / one[k]:.2f})" if one[k] else ""
    return f"{one[k]} at 1x, {four[k]} at 4x{grown}"


def breaches(spec: Spec, one, four) -> list[str]:
    """What fails the path: a count over the growth budget, a count at 4x over its ceiling."""
    return [*(f"{k}: {counts(one, four, k)} over the budget x{spec.budget}"
              for k in sorted({*one, *four}) if four[k] > spec.budget * one[k] + SLACK[spec.budget]),
            *(f"{k}: {four[k]} at 4x over its ceiling {cap}" for k, cap in spec.ceilings.items() if four[k] > cap)]


def pinned(spec: Spec, one, four) -> list[str]:
    """A flat path's absolute counts against `PINS` (scale_pins.py): a count above its pin fails, whichever scale, and
    the operator's word raises it; a count below it prints the line that lowers the pin, and never fails."""
    if spec.budget != FLAT:
        return []
    pin = PINS.get(spec.name, {})
    out = []
    if missing := [k for k in PINNED if k not in pin]:
        line = ", ".join(f'"{k}": ({one[k]}, {four[k]})' for k in PINNED)
        out.append(f"{spec.name}: no pin for {', '.join(missing)}; pin line: \"{spec.name}\": {{{line}}},")
    for k in PINNED:
        if k not in pin:
            continue
        was_one, was_four = pin[k]
        if one[k] > was_one or four[k] > was_four:
            out.append(f"{spec.name}: {k} is {one[k]} at 1x, {four[k]} at 4x over its pin of {was_one}, {was_four} "
                       "(a raise needs the operator's word)")
        elif one[k] < was_one or four[k] < was_four:
            LOWER.append(f"{spec.name}: {k} is {one[k]} at 1x, {four[k]} at 4x, below its pin of {was_one}, "
                         f"{was_four}: lower the pin in scale_pins.py")
    return out


@pytest.mark.parametrize("spec", [pytest.param(s, id=s.name) for s in SPECS])
def test_work_stays_within_its_budget(spec: Spec, counted):
    one, four = (counted(spec.builder, scale, spec.named) for scale in SCALES)
    over = breaches(spec, one, four)
    RESULTS[spec.name] = (one, four, "OVER" if over else "ok")
    failed = over + pinned(spec, one, four)
    assert not failed, "\n".join(failed)
