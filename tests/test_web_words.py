"""The pages' words for the ledger's values (`web/words.json`, which the client imports at its build): each vocabulary
words exactly the values the server declares for it."""
import inspect
import json
from collections.abc import Iterable
from pathlib import Path
from typing import get_args

from magi import web
from magi.config import schema
from magi.config.control import parts
from magi.config.defaults import PlannerDirective
from magi.coordinator import directives, gate_kinds, thread
from magi.engagement import briefmarks, layout, profile, threads
from magi.engagement import models as E
from magi.engagement.render import model
from magi.engagement.settings import SPECS, Taken
from magi.exec import gateway as recorded
from magi.mcp.tools_planner import PlannerTools
from magi.pods import gateway
from magi.runtime.ending import CoolCause
from magi.state import (
    access,
    chain_links,
    dead_ends,
    facets,
    goals,
    inbox,
    labels,
    lifecycle,
    modes,
    picks,
    runs,
    steers,
)
from magi.state import models as M
from magi.state.views import access as by_account
from magi.web import assistant, foothold_map
from magi.web.tabs import findings, planner, targets
from magi.wrapperflags import POD_CAPS

WORDS: dict[str, dict[str, str]] = json.loads((Path(web.__file__).parent / "words.json").read_text())
REST = (*get_args(M.RunStatus), *get_args(layout.RestStatus))
VOCABULARIES: dict[str, Iterable[str]] = {
    "row-status": lifecycle.STATUSES,
    "step-kind": foothold_map.KINDS,
    "step-says": foothold_map.KINDS,
    "step-by": foothold_map.BYS,
    "step-how": foothold_map.HOWS,
    "step-proof": foothold_map.PROOFS,
    "foothold-level": get_args(M.Level),
    "foothold-on": get_args(M.Level),
    "verdict": get_args(M.Verdict),
    "pick": picks.STATES,
    "lead-group": findings.LEAD_GROUPS,
    "dead-end-group": findings.DEAD_END_GROUPS,
    "dead-end": dead_ends.LISTS,
    "dead-end-kind": get_args(M.DeadKind),
    "wait": (*get_args(M.WaitKind), *get_args(M.JudgedBy)),
    "facet-state": facets.STATES,
    "ask": gate_kinds.KINDS,
    "producer": get_args(M.Producer),
    "start-why": get_args(M.SpawnWhy),
    "start-cause": inbox.CAUSES,
    "stage-read": get_args(M.StageRead),
    "steer": steers.STANDINGS,
    "facet-origin": get_args(M.FacetOrigin),
    "closer": facets.CLOSERS,
    "ruling": facets.RULED,
    "outcome": get_args(M.AttemptOutcome),
    "review": (*get_args(M.FindingReview), *get_args(M.DeliverableVerdict)),
    "review-chip": findings.STATUSES,
    "web-verdict": recorded.VERDICTS,
    "web-how": recorded.HOWS,
    "proof-state": get_args(M.ProofState),
    "grade": M.PROOF_SHOWS,
    "instance": get_args(M.InstanceStatus),
    "finding-status": get_args(M.FindingStatus),
    "severity": (*M.SEVERITIES, M.UNRATED),
    "phase": (*get_args(goals.Phase), *get_args(layout.RunPhase)),
    "why": get_args(M.WaiveKind),           # these two by the argument whose choices a form words
    "kind": get_args(M.GoalKind),
    "goal-by": get_args(M.GoalBy),
    "work": get_args(modes.Work),
    "owner": get_args(modes.Owner),
    "setting-origin": (*get_args(M.SettingOrigin), "default"),
    "setting-taken": get_args(Taken),
    "brief-state": get_args(briefmarks.State),
    "brief-readers": get_args(briefmarks.Readers),
    "brief-held": get_args(briefmarks.Held),
    "brief-lapsed": get_args(briefmarks.Lapsed),
    "min_grade": M.PROOF_SHOWS,              # these three by the argument whose choices a form words
    "group": get_args(model.Group),
    "audience": get_args(profile.Audience),
    "link-status": chain_links.SHOWN_STATUSES,
    "proposal": get_args(threads.ProposalState),
    "gate-settled": thread.SETTLED,
    "turn-cause": get_args(M.WakeCause),
    "turn-work": {*get_args(M.WakeCause), "looked"} - {"said"},
    "turn-work-many": {*get_args(M.WakeCause), "looked"} - {"said"},
    "message-standing": ("sent", "next-step", "seen", "answering", "unanswered"),
    "proof-kind": get_args(M.ProofKind),
    "cred-status": get_args(M.CredStatus),
    "cred-type": get_args(M.CredType),
    "login-answer": get_args(M.LoginAnswer),
    "login-standing": by_account.ANSWERS,
    "login-was": filter(None, access.RIGHTS),
    "right-mark": ("claimed", "doubt"),
    "cleanup-status": get_args(M.CleanupRowStatus),
    "cleanup-kind": get_args(M.CleanupKind),
    "cleanup-owner": get_args(M.CleanupOwner),
    "guardrail-verdict": get_args(M.GuardrailVerdict),
    "sharing": get_args(M.Sharing),
    "cost-basis": runs.COST_MARKS,
    "label-group": labels.GROUPS,
    "recorded-by": (targets.SESSION,),
    "auto_approve": modes.AUTO_APPROVABLE,       # these by the control they are picked in
    "step": get_args(modes.Refusable),
    "caps": POD_CAPS,
    "mode": get_args(modes.Mode),
    "unknown_hosts": get_args(modes.UnknownHostsPolicy),
    "promote_after": get_args(E.PromoteAfter),
    "admission": get_args(E.Admission),
    "names": get_args(E.Names),
    "dead_end_claims": get_args(modes.DeadEndClaims),
    "depth": get_args(E.Depth),
    "installs": get_args(E.Installs),
    "fixtures": get_args(modes.RoeFixtures),
    "brute_force": get_args(E.BruteForce),
    "default_credentials": get_args(E.DefaultCredentials),
    "probe": get_args(E.Probe),
    "network": SPECS["pod.network"].choices,
    "gateway": SPECS["pod.gateway"].choices,
    "way-out": gateway.WAYS,
    "gateway_tls": SPECS["pod.gateway_tls"].choices,
    "billing": parts("billing", schema.Binding.model_fields["billing"])["choices"],
    "rate_limit": parts("rate_limit", schema.Provider.model_fields["rate_limit"])["choices"],
    "cool-cause": CoolCause,
    "planner_session": ("off", "shadow", "direct"),
    "planner_directs": get_args(PlannerDirective),
    "directive-argument": {p for name in get_args(PlannerDirective)
                           for p in inspect.signature(getattr(PlannerTools, name)).parameters if p != "self"},
    "did": (*directives.DID, assistant.DID_UNNAMED),
    "did-many": (*directives.DID, assistant.DID_UNNAMED),
    "decision-group": planner.GROUPS,
    "run-header": REST,
    "run-end": get_args(M.RunEndWhy),
    "goal-standing": get_args(goals.Standing),
}


def test_every_declared_value_has_a_word_and_no_word_is_left_without_a_value():
    assert {name: set(words) for name, words in WORDS.items()} == {name: set(values) for name, values in VOCABULARIES.items()}
    assert [(name, value) for name, words in WORDS.items() for value, word in words.items() if not word.strip()] == []
