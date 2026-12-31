"""The credential guard: a recorded credential is used only as its decision allows, and each use is on the record. What
passes, what is refused and what asks for a gate is told in docs/architecture/worker-tools.md (The credential guard).

- A use is a command that is given a credential's reference, file or username and reaches a destination, one it does not
  spell too (`accountguard.used`, `NOT_READ`). A password typed with none of these passes unrecorded, and so does a copy that
  the same line makes (`cp loot/k /tmp/k; ssh -i /tmp/k …`).
- An approval holds for every row and every host in scope, and so does the operator's denial. The gate policy's denial is that
  of one gate: the credential stays undecided, and its next use asks again.
- How rows share a test account in use is the account guard's to decide, in the same pin (`read`).
- A provided login that names targets, and what derives from it, is given to those alone (`_away`), as engagement.yaml says
  at the use: never by the ledger's `suspected_on` or an outcome on record, to which workers add. Its secret is the one value read, on
  the harness's side and for a host outside them (`_typed`); it enters no text, log or event."""
from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, NamedTuple
from urllib.parse import unquote

from magi.addresses import address_key, hostname, networks
from magi.engagement.models import SecretUnreadable
from magi.exec.scope import ScopeCheck, explicit, login_scope
from magi.exec.takein import mapped_on
from magi.state import gate_ask as GA
from magi.state import leases as LS
from magi.state import picks as PK
from magi.state import refusal as RF
from magi.state.fold.leases import DERIVED
from magi.state.fold.registry import records
from magi.state.rows import find
from magi.state.secret_gate import shown_cred

from . import accountguard
from .guard import Ask

if TYPE_CHECKING:
    from magi.engagement.models import ProvidedCredential
    from magi.exec.extract.assembly import Contact, Found
    from magi.exec.extract.walk import Line
    from magi.state.store import EventStore

    from .calltext import CallText, Login

Use = tuple[str, str]      # (credential reference, destination) a passing text uses
NOT_READ = "a destination the command does not spell"      # the target of a use on one (`Contact.unread`)


class Reading(NamedTuple):
    """What the guard decides a text by, read at one head."""
    st: Mapping
    ix: LS.Index
    named: list[dict]              # the credentials it decides: those used that are no account in use, or a shared one
    uses: list[Use]                # of these and of the accounts the account guard lets the row use
    derived: Mapping[str, str]     # the links up the chains of the credentials of `uses` and `named` (`Derivations.links`)
    away: Mapping[str, str] = {}   # credential reference -> why its login is not for a destination of its uses


@dataclass(frozen=True)
class Pending:
    """The refusal of an undecided credential's use: the `cred-use` gate it asks for, and the reference shown."""
    ask: Ask
    ref: str


@dataclass(frozen=True)
class Ruling:
    """The uses a passing text makes, or a refusal for each credential refused."""
    uses: list[Use] = field(default_factory=list)
    refusals: tuple[str | Pending, ...] = ()

    @property
    def refused(self) -> bool:
        return bool(self.refusals)

    @property
    def asks(self) -> tuple[Ask, ...]:
        """The gates whose answers the refused call waits for."""
        return tuple(m.ask for m in self.refusals if isinstance(m, Pending))


def destinations(c: Contact) -> list[str]:
    """The destinations a command reaches, but those every command may name; a range is one. `NOT_READ` comes last, where
    it reaches one it does not spell."""
    return [*map(str.lower, explicit(c.ips, c.hosts)), *([NOT_READ] if c.unread else [])]


def reached(line: Line, found: Found) -> accountguard.Reach:
    """What each command of `line` is given and the destinations it reaches; one that reaches none is left out."""
    out = [(c.own, destinations(c)) for c in found.contacts]
    if not any(to for _n, to in out):
        return accountguard.Reach()
    given, held = line.given()
    return accountguard.Reach(given, [(held[n], to) for n, to in out if to])


def _blocked(ref: str, *, account: bool = False) -> str:
    by = "a denied `account` gate bars" if account else "the operator denied"      # the policy may have denied that gate
    return (f"refused: {by} the use of {ref} — a hard block: the operator alone may allow it again. Do not reshape "
            "the command or find another way to present it; carry on with other work and say so in your hand-back.")


def _provided(st: Mapping, derived: Mapping[str, str], cred: str) -> str | None:
    """The provided login that credential `cred` is, or derives from however many logins up."""
    seen = set[str]()
    while cred not in seen:
        if (find(st["cred_approvals"], "cred", cred) or {}).get("found_on") == LS.PROVIDED_FOUND_ON:
            return cred
        seen.add(cred)
        cred = derived.get(cred, cred)
    return None


def _known(store: EventStore, host: str) -> set[str]:
    """What `host` goes by in the ledger, and the addresses the map holds it on."""
    return PK.goes_by(store, host) | {*mapped_on(store, host)}


def _covered(store: EventStore, check: ScopeCheck, to: str) -> bool:
    """Whether the targets of `check` cover destination `to`, a host by any name or address the ledger gives it or them; a
    range, whole."""
    nets = networks(to)
    if len(nets) > 1 or nets and nets[0].num_addresses > 1:
        return all(check.holds(str(n)) for n in nets)
    name = address_key(to) or hostname(to)
    return any(map(check.holds, _known(store, name))) or any(name in _known(store, t) for t in check.scope_hosts)


def _typed(ctx, pc: ProvidedCredential, text: str) -> bool:
    """Whether `text` holds the secret of `pc` as typed, a URL's escapes read, and its username beside it where it has one:
    no part of a longer word, but behind a one-letter option (`-pSECRET`). Nothing else is given the secret."""
    try:
        secret = pc.value(ctx.eng_dir)
    except SecretUnreadable:
        return False
    whole, user = rf"(?:(?<!\w)|(?<=\s-\w)){re.escape(secret or '')}(?!\w)", (pc.username or "").strip().casefold()
    return bool(secret) and any((m := re.search(whole, t)) is not None and user in f"{t[:m.start()]} {t[m.end():]}".casefold()
                                for t in (text, unquote(text)))


def _away(ctx, st: Mapping, derived: Mapping[str, str], reach: accountguard.Reach) -> dict[str, str]:
    """The refusal of each provided login, or credential derived from one, that a command of `reach` gives a host its login
    is not for: by reference or file, or the login's secret as typed. A username alone is none. A destination the text does
    not spell passes, as do the pod itself (a listener) and a host of `scope.login_only`, which no target can name."""
    if (eng := ctx.engagement()) is None:
        return {}
    out, told = dict[str, str](), accountguard.told(st, reach)
    for pc in eng.roe.provided_credentials:
        if (check := login_scope(eng, pc)) is None:
            continue
        for c in told:
            mine = [ref for ref in c.refs if _provided(st, derived, ref) == pc.ref]
            if not mine and pc.username and pc.ref not in c.users:
                continue
            to = [t for t in c.to if t != NOT_READ and not _covered(ctx.store, check, t)
                  and (ctx.scope is None or not ctx.scope.is_self(t) and ctx.scope.classify(t) != "login-only")]
            if to and not mine and _typed(ctx, pc, reach.text(c.at)):
                mine = [pc.ref]
            for ref in mine if to else ():
                shown = shown_cred({"cred": ref})[0] + ("" if ref == pc.ref else f" (derived from {pc.ref})")
                out[ref] = (f"refused: {shown} is a provided login for {', '.join(pc.targets)} alone, and this command gives it "
                            f"to {', '.join(to[:5])}. Do this work there with another login, or say in your hand-back that "
                            "this one is worth trying there, so that the operator can add the target")
    return out


def _decide(ctx, got: Reading, c: Mapping) -> str | Pending | None:
    """Why the calling row may not use credential `c` now, a refusal or the gate that an undecided use asks for; None when
    it may."""
    st, derived = got.st, got.derived
    ref = shown_cred(c)[0]
    if LS.denied(st, c):
        return _blocked(ref, account=LS.account_denied(st, c))
    if (revoked := LS.revoked_source(st, derived, c["cred"], ix=got.ix)) is not None:      # however deep, even once approved
        return _blocked(f"{ref} (derived from {shown_cred(revoked)[0]})", account=LS.account_denied(st, revoked))
    if LS.suspected(st, c):
        return (f"refused: {ref} is a provided account the login check did not log in — it stays out of "
                "use until a later check logs it in, and no gate opens for it. Carry on without it and say so in your "
                "hand-back.")
    # whatever the policy approves by itself: another row's use could end the login challenge of the row that creates it
    if c.get("test_account") and LS.acct(st, c).get("account") != "approved":
        return (f"refused: {ref} is a test account a worker recorded and it is not approved yet — one recorded as a "
                "fixture whose creation was approved is in use from the coordinator's next pass, in a moment; any other "
                "once its `account` gate is approved. It is then the row's that created it alone, until that row gives it "
                "to the others; carry on with other work and send the command again later")
    if LS.recovered(st, derived, c) and (why := ctx.refused({"kind": "cred-use"})):
        return why
    source = find(st["cred_approvals"], "cred", derived.get(c["cred"], ""))
    if LS.status(st, c) != "pending":
        return None
    if source is not None and LS.status(st, source) == "approved":
        return None                             # a derived token inherits its source's approval (the coordinator writes it)
    if "cred-use" in ctx.auto_gates:
        return None                             # the policy approves it by itself (the coordinator writes it)
    asking = GA.cred_gates(st, c["cred"])                # by the credential it names, on any row, never by a step
    n = next(i for i, x in enumerate(st["cred_approvals"], 1) if x["cred"] == c["cred"])
    step = (f"use recovered credential {n}, {ref} ({c.get('type') or 'password'}) — approve it: every row uses it on any "
            "host in scope, to check whether it works there too included; deny: no row uses it until a later approval")
    ev = GA.gate("cred-use", ctx.scope_item or ctx.worker_id, step, cred=c["cred"])
    return Pending(Ask(ev, asking[0] if asking else None), ref)


def requested(ctx, cred: str) -> str | Pending | None:
    """`_decide` of credential `cred` for a request that names it outside a use. A reference the ledger does not record is
    refused and not repeated: it may be a secret."""
    with ctx.store.pinned():
        st, ix, _ = ctx.store.leased()
        if (c := find(st["cred_approvals"], "cred", cred)) is None:
            return ('refused: a cred-use gate names a credential the ledger records: gate_request(kind="cred-use", '
                    "cred=<the reference record_cred recorded it under>, next_step=<what the use is for>) — nothing "
                    "recorded")
        return _decide(ctx, Reading(st, ix, [c], [], ctx.store.projected(DERIVED).links(cred)), c)


def _asked(ctx, p: Pending) -> str:
    """Ask for `p`'s gate unless the read found one that asks about the credential; the refusal. The write decides again,
    so no second gate opens and none on a use decided since."""
    opened, ref = p.ask.asked, p.ref
    if not opened:
        ctx.live()
        try:
            ctx.store.apply(p.ask.event, actor=ctx.actor, stamp=ctx.stamp)
            opened = True
        except (RF.UseAsked, RF.GateDecided):   # a gate asks already since the read, or holds this row's step
            opened = True
        except RF.UseDecided as e:              # decided since the read: no gate asks again
            if e.denied:
                return _blocked(ref)
            return (f"refused: the use of {ref} was decided as this call asked for its `cred-use` gate — send the same "
                    "command again: it is decided as the ledger now stands")
        except RF.Refused:                      # a helper session holds no gate: its handler is told by the hand-back
            pass
    return (f"refused: {ref} is a recovered credential and its use is not approved yet — "
            + ("a cred-use gate is open for it (rules/core.md §2; once approved every row may use it on any host in scope)"
               if opened else "you hold no gate of your own: carry on with other work, say in your hand-back that its "
                              "use waits for its `cred-use` gate, and retry once that gate is decided"))


def read(ctx, text: CallText | Login) -> Reading | None:
    """What the guard decides `text` by, once the account guard passed it at the same head; None when it uses no
    credential."""
    rows = (st := ctx.store.state)["cred_approvals"]
    unnamed = any(c.get("found_on") == LS.PROVIDED_FOUND_ON and not c.get("username") for c in rows)
    if not rows or not accountguard.used(st, text.reach) and not (unnamed and text.reach.to):
        return None
    with ctx.store.pinned():
        st, ix, _ = lease = ctx.store.leased()
        held = ctx.rule(accountguard, accountguard.Pinned(text.reach, lease)).held
        used = accountguard.used(st, text.reach)
        named = [c for c, _to in used if not LS.account(st, c) or LS.state(st, c, ix=ix) == LS.SHARED]
        passing = {c["cred"] for c in (*named, *held)}
        uses = [(c["cred"], t) for c, to in used if c["cred"] in passing for t in to]
        derived = ctx.store.projected(DERIVED).links(*passing)
        return Reading(st, ix, named, uses, derived, _away(ctx, st, derived, text.reach))


def decided(ctx, got: Reading | None) -> Ruling:
    if got is None:
        return Ruling()
    why = {c["cred"]: m for c in got.named if (m := _decide(ctx, got, c)) is not None}
    # a denial stands above the login's targets, and no gate is asked for a use they refuse
    why |= {ref: m for ref, m in got.away.items() if not isinstance(why.get(ref), str)}
    if why:
        return Ruling(refusals=tuple(why.values()))
    return Ruling(uses=got.uses)


def record(ctx, ruling: Ruling) -> str:
    """Ask for the gates of a refused ruling, or record each use of a passing one, once a session for a credential and a
    destination. The record is part of the use: one the ledger refuses refuses the call."""
    if ruling.refused:
        return "; ".join(m if isinstance(m, str) else _asked(ctx, m) for m in ruling.refusals)
    if not records(ctx.role, "cred.use"):       # a reviewer's use is decided like any other and leaves no record
        return ""
    for cred, target in ruling.uses:
        if (cred, target) in ctx.cred_used:
            continue
        ctx.live()
        ctx.store.apply({"kind": "cred.use", "cred": cred, "scope_item": ctx.scope_item or ctx.worker_id,
                         "worker": ctx.worker_id, "target": target}, actor=ctx.actor, stamp=ctx.stamp)
        ctx.cred_used.add((cred, target))
    return ""
