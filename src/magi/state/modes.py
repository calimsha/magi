"""The mode of an engagement, how a gate of each kind is ruled under it, and the unknown-host policy.

`_ruled` is the one rule that decides a gate kind from the mode, the target owner's policy, what the work may contact
and the `roe` settings. docs/architecture/gates.md (Gate policy, Modes) tells the ruling of each kind and what each mode
does. What depends on one gate, such as the host or the finding it names, is decided by
coordinator/policy.py::open_gate_policy.

`undeclared` decides what becomes of a destination that no entry of the scope, no tooling host and no operator rule
names. docs/architecture/scope.md (Decision order) tells when it is asked."""
from __future__ import annotations

from collections.abc import Callable, Collection, Iterable, Mapping
from dataclasses import dataclass
from functools import cache
from types import MappingProxyType
from typing import TYPE_CHECKING, Any, Final, Literal, NamedTuple

from magi.addresses import overlaps, pattern_term

from . import gate_table as TB

if TYPE_CHECKING:
    from .log import Log
    from .models import GateKind  # state/models.py imports this module: annotations only

# the kinds of work (content/work/<kind>.yaml) and the target owners (content/owners/<owner>.yaml)
Work = Literal["flag-hunt", "pentest", "external-surface", "red-team", "code-audit", "osint", "bug-bounty"]
Owner = Literal["client", "program", "lab", "own"]
Mode = Literal["supervised", "auto", "ctf"]
UnknownHosts = Literal["refuse", "gate", "allow"]            # what engagement.yaml and an owner's file may set
UnknownHostsPolicy = Literal[UnknownHosts, "add"]            # `add` comes from a self-scoping mode alone
# `refuse_not_lab`: `add` refuses a destination that the mode does not take in or whose allow the operator withdrew
Undeclared = Literal["refuse", "refuse_not_lab", "gate", "allow", "add"]
# wait for the operator, approve and log it, or deny it
GatePolicy = Literal["block", "auto_log", "deny"]
_STRICTNESS: Final[tuple[GatePolicy, ...]] = ("auto_log", "block", "deny")     # least restrictive first
# what a kind of work contacts: remote targets, local instances and repositories alone, or nothing of its subject
Contact = Literal["remote", "local", "none"]
# which dead ends of a kind of work are claims (state/dead_ends.py)
DeadEndClaims = Literal["structural", "every"]
# whether a state change on a fixture of the asking row is approved and logged (`own`) or ruled as any state change
RoeFixtures = Literal["off", "own"]
# the kinds of step `roe.refused` may name: gate kinds, and `crack`, an ask of the kind `operator`
Refusable = Literal["noise", "state-change", "destructive", "active-interaction", "disclosure", "cred-use", "crack"]
Refusals = Mapping[str, str]                                 # each kind refused, with the sentence that says so
_NONE: Final[Refusals] = MappingProxyType({})


class Pair(NamedTuple):
    """An engagement's kind of work and target owner, recorded when it is created and never changed."""
    work: Work
    owner: Owner

    def __str__(self) -> str:
        return f"{self.work}/{self.owner}"

    @classmethod
    def of(cls, engagement: Mapping[str, Any]) -> Pair | None:
        """The pair a ledger's engagement row holds; None while the ledger is not initialised."""
        return cls(engagement["work"], engagement["owner"]) if engagement["work"] and engagement["owner"] else None


@dataclass(frozen=True)
class ModeFacts:
    prompt: str             # the worker system prompt's mode line
    approves_gates: bool       # a kind the owner's policy decides is approved and logged, one it denies too
    self_scoping: bool         # what the target led to joins the scope without the operator (exec/takein.py)
    unattended: bool = False   # nobody answers a gate: what would wait for the operator is denied
    revise_rounds: int = 2     # the reviewer's `revise` verdicts one finding may take


MODES: Final[Mapping[Mode, ModeFacts]] = {
    "supervised": ModeFacts(
        prompt=("Mode: supervised — the operator answers every gate the policy below keeps: raise it and end your "
                "turn."),
        approves_gates=False, self_scoping=False),
    "auto": ModeFacts(
        prompt=("Mode: auto — unattended: nobody answers gates, so a gate the policy below does not approve is denied "
                "at once; one that names the high or critical lead or finding of your row its step serves "
                "(gate_request's `finding`) waits for the operator instead, unless the engagement denies its kind "
                "outright. Do not wait for one: continue with other facets or hand back. A budget gate pauses the run; "
                "an operator question parks your row alone until the operator answers it."),
        approves_gates=False, self_scoping=False, unattended=True),
    "ctf": ModeFacts(
        prompt=("Mode: ctf — a sanctioned, disposable lab target: gates are approved and logged as below, destructive "
                "included. A private address joins scope when you reach it once a record of a host in scope names it "
                "(record_map: a fact of the host whose answer, file or certificate gave it), and so does a lab-TLD name "
                "on such an address. A network, a neighbour of the target and a public destination wait for the "
                "operator: the range the VPN routes holds other people's machines. A host behind the target is reached "
                "through a foothold on it, by the address read there. Report a new host with "
                "gate_request(kind=\"new-host\", host=...)."),
        approves_gates=True, self_scoping=True, revise_rounds=1),
}

# the gate kinds that hold several asks: a gate of one records which it is
ASKED_GATES: Final = frozenset(TB.kinds(lambda r: r.asks))

# the gate kinds `gate_policy` leaves to the operator whatever the mode, the owner's policy and the `roe` settings
OPERATORS: Final = frozenset(TB.kinds(lambda r: r.decides == "operator"))

# the gate kinds `roe.auto_approve` may name
AUTO_APPROVABLE: Final[tuple[GateKind, ...]] = TB.kinds(lambda r: r.decides == "roe")

# the loosest ruling of each gate kind on a work that contacts nothing, in every mode and past every `roe` setting
NO_CONTACT: Final[Mapping[GateKind, GatePolicy]] = {k: TB.TABLE[k].no_contact for k in TB.kinds(lambda r: r.no_contact != "auto_log")}


def refusal(refused: Refusals, kind: GateKind, ask: str | None = None) -> str:
    """That the engagement refuses each step a gate of `kind` and `ask` is about, with the sentence that says so; "" where
    it does not. A change of a row's own object is a state change."""
    named = ask if ask == TB.CRACK else "state-change" if kind == "state-change-own" else kind
    said = refused.get(named)
    return "" if said is None else f"the engagement refuses every {named} step (roe.refused)" + (f': "{said}"' if said else "")


def strictest(rulings: Iterable[GatePolicy]) -> GatePolicy:
    """The most restrictive of `rulings`."""
    return max(rulings, key=_STRICTNESS.index)


def gate_policy(mode: Mode, owner_policy: Mapping[GateKind, GatePolicy], contact: Contact, kind: GateKind,
                auto_approve: Collection[str] = (), fixtures: RoeFixtures = "off", refused: Refusals = _NONE) -> GatePolicy:
    """What the coordinator does with a gate of `kind`, but for what a single gate changes (the module docstring)."""
    return _ruled(mode, owner_policy, contact, kind, auto_approve, fixtures, refused)[0]


def unanswered(mode: Mode, owner_policy: Mapping[GateKind, GatePolicy], contact: Contact, kind: GateKind,
               auto_approve: Collection[str] = (), fixtures: RoeFixtures = "off", refused: Refusals = _NONE) -> bool:
    """Whether `gate_policy` denies a gate of `kind` only because nobody answers it. Such a gate waits after all when it
    is on a high or critical path (ADR-0039)."""
    return _ruled(mode, owner_policy, contact, kind, auto_approve, fixtures, refused)[1]


def _ruled(mode: Mode, owner_policy: Mapping[GateKind, GatePolicy], contact: Contact, kind: GateKind,
           auto_approve: Collection[str], fixtures: RoeFixtures, refused: Refusals) -> tuple[GatePolicy, bool]:
    """(`gate_policy`, `unanswered`) of one gate kind."""
    loosest: Mapping[GateKind, GatePolicy] = NO_CONTACT if contact == "none" else {}
    if kind == "out-of-scope" or refusal(refused, kind):
        return "deny", False
    if kind in OPERATORS:
        return "block", False
    if kind == "access":                      # the owner's entry in every mode: no mode knows an access was provided
        return owner_policy.get(kind, "block"), False
    if kind == "account-exclusive":           # it only narrows the run: no owner's entry is read for it
        return ("auto_log" if MODES[mode].approves_gates or MODES[mode].unattended else "block"), False
    if kind == "state-change-own":
        if fixtures == "own" and "deny" not in (owner_policy.get("state-change"), loosest.get("state-change")):
            return "auto_log", False
        kind = "state-change"
    facts = MODES[mode]
    pol = owner_policy.get(kind, "block")
    if kind == "destructive" and pol == "auto_log":
        pol = "block"
    if facts.approves_gates:
        pol = "auto_log"
    pol = strictest((pol, loosest.get(kind, "auto_log")))
    if not facts.unattended or pol != "block":
        return pol, False
    if kind == "checkpoint" or (kind in AUTO_APPROVABLE and kind in auto_approve):
        return "auto_log", False
    return "deny", True


def unknown_hosts_default(mode: Mode, owner_policy: UnknownHosts) -> UnknownHostsPolicy:
    """The unknown-host policy while engagement.yaml sets no `scope.unknown_hosts`."""
    return "add" if MODES[mode].self_scoping else owner_policy


def withdrawn(log: Log) -> Callable[[str], str | None]:
    """A reader that gives, for a host, the host of an allow rule that the operator removed, has not set again and that
    shares a destination with it. A deny he lifts withdraws nothing. The log is read once, at the first host asked."""
    @cache
    def gone() -> tuple[str, ...]:
        if not log.last_position(("scope.rule_remove",)):
            return ()
        stands: dict[str, str] = {}
        out: dict[str, None] = {}
        for e in log.tail(0, ("scope.rule", "scope.rule_remove")):
            if e["kind"] == "scope.rule":
                stands[e["host"]] = e["action"]
                if e["action"] == "allow":
                    out.pop(e["host"], None)
            elif stands.pop(e["host"], None) == "allow":
                out[e["host"]] = None
        return tuple(out)
    return lambda host: next((h for h in gone() if overlaps(pattern_term(h), pattern_term(host))), None)


def undeclared(policy: UnknownHostsPolicy, host: str, gone: Callable[[str], str | None], *, lab_host: bool) -> Undeclared:
    """What the scope check does with undeclared destination `host` under `policy`. `lab_host` says whether the mode
    takes the host in, and `gone` is the reader `withdrawn` gives: an allow the operator withdrew is not given again."""
    if policy == "add" and (not lab_host or gone(host) is not None):
        return "refuse_not_lab"
    return policy
