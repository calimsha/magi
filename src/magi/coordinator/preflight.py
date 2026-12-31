"""The preflight: what a run start checks of its environment and its access before any worker starts. This module is the
home of that decision. docs/architecture/run.md ("The preflight") tells each check.

- The gateway, the side container, the egress and the accounts can fail, and so can asking the pod for its routes. What
  the probes reach, an `asn` scope entry without prefixes and the test accounts of each host are only journaled.
- A name that does not resolve in the pod is no failure. A lookup or a probe that cannot run is one.
- The probes and the logins go to no host outside the scope. The egress is the address the pod's own route selects, and
  no service is asked for it.
- The pod reads the secret of a login from its file and sends it to the form alone. Of the answer the coordinator sees
  the status and whether it matched. A login that a limit leaves no room for is left out, which the journal says.
- The probes run on the event loop, with a beat between two entries. A login, which may take `LOGIN_SECONDS`, runs off
  it."""
from __future__ import annotations

import asyncio
import ipaddress
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass, replace
from functools import partial
from typing import TYPE_CHECKING, Literal

from magi.addresses import address, hostname, network
from magi.engagement.loader import expanded
from magi.engagement.models import LoginCheck, ProvidedCredential, ScopeEntry, egress_net
from magi.engagement.profile import gateway_unfit
from magi.exec import gateway as GW
from magi.exec import side as SD
from magi.exec.extract import destination
from magi.exec.gui import evidence_path
from magi.exec.ratebucket import rate_bucket
from magi.exec.scope import ScopeCheck, login_scope
from magi.exec.service import POD_FAILURES
from magi.mcp import loginguard as LG
from magi.redaction import redact_secret_text
from magi.state import leases as LS
from magi.state import reach as R
from magi.state import rows as RW
from magi.state.queries import map_host
from magi.state.refusal import Refused
from magi.state.views.planner import live_hosts

from . import reach as RP
from .targets import rowless

if TYPE_CHECKING:
    from pathlib import Path

    from magi.exec.service import ExecService

    from .loop import Coordinator

REMOTE = ("host", "cidr", "domain", "url")     # the scope entry kinds that name a network target outside the pod
ENTRIES = 32                                   # scope entries one run start probes; the rest are counted, not probed
FAMILY = {4: "IPv4", 6: "IPv6"}
LOGIN_SECONDS = 20                             # the bound of one login request
DEFAULT_ROUTE = "ip -4 route show default"     # prints nothing in a pod that has none

# $1 the form's URL, $2 and $3 the username's field and value, $4 the password's field, $5 the pod path of the secret,
# $6 the success pattern, $7 the bound in seconds. The secret goes by standard input, never onto a command line.
LOGIN_SCRIPT = (
    'command -v curl >/dev/null 2>&1 || { echo no-curl; exit 0; }\n'
    '[ -r "$5" ] || { echo no-secret; exit 0; }\n'
    'out=$(mktemp) || { echo no-tmp; exit 0; }\n'
    'trap \'rm -f "$out"\' EXIT\n'
    'tr -d \'\\r\\n\' < "$5" | curl -sS -k -i -o "$out" -w \'http %{http_code}\\n\' --max-time "$7" '
    '--proto \'=http,https\' --data-urlencode "$2=$3" --data-urlencode "$4@-" -- "$1" 2>/dev/null\n'
    'printf "curl %s\\n" "$?"\n'
    'grep -Eiq -e "$6" "$out" 2>/dev/null\n'
    'printf "match %s\\n" "$?"\n'
)
# why a login script ran no request
_NOT_RUN = {"no-curl": "the pod has no curl", "no-secret": "the account's secret file is not readable in the pod",
            "no-tmp": "the pod gave no temporary file"}
# curl exit statuses a request without an answer ends with
_NO_ANSWER = {6: "its host does not resolve in the pod", 7: "the connection failed", 28: "no answer in time",
              35: "the TLS handshake failed", 52: "the server sent nothing", 56: "the connection was cut"}

_ACCOUNT_REMEDY = ("it stays out of use until a later check logs it in: ask the client about the account, replace its "
                   "secret with magi cred add, or correct roe.login_check")
_LOGIN_REMEDY = ("an account without a verdict stays as it was: check roe.login_check and that the pod reaches the form "
                 "over the address family it uses, then start the run again")
_SCOPE_REMEDY = ("no account was checked: point roe.login_check.url at a login form on an in-scope host, or add its "
                 "host to the scope")
_EGRESS_REMEDY = "have the client allow that address, make the pod leave from a listed one, or correct roe.egress_allow"
_UP = "magi pod up"
_ROUTES_REMEDY = "check that the pod is up and answers an exec, then start the run again"


@dataclass(frozen=True)
class Failure:
    """One failed check."""
    check: str              # its kind, such as `egress`
    subject: str            # what it is about: an address, a part of the gateway, a credential's reference
    why: str                # what the check saw
    remedy: str             # what the operator can do about it
    new: bool = False       # an account that was approved until now

    @property
    def finding(self) -> tuple[str, str, str]:
        """(its name, which stays the same however `why` reads, what the check saw, its remedy), secrets redacted."""
        return redact_secret_text(f"{self.check} {self.subject}"), redact_secret_text(self.why), self.remedy


@dataclass(frozen=True)
class Login:
    """What one login request showed of its account."""
    ok: bool | None         # whether the answer holds the success pattern; None: no verdict
    why: str


def read_login(output: str) -> Login:
    """What the output of `LOGIN_SCRIPT` says of the login."""
    lines = {k: v.strip() for k, _, v in (ln.partition(" ") for ln in output.splitlines())}
    if (why := next((w for k, w in _NOT_RUN.items() if k in lines), None)) is not None:
        return Login(None, why)
    try:
        curl, match = int(lines["curl"]), int(lines["match"])
    except (KeyError, ValueError):
        return Login(None, "the check printed no result")
    if curl != 0:
        return Login(None, "no answer: " + _NO_ANSWER.get(curl, f"curl ended with status {curl}"))
    answer = f"HTTP {lines['http']}" if lines.get("http", "").isdigit() else "an answer"
    if match == 0:
        return Login(True, answer)
    if match == 1:
        return Login(False, f"{answer} without the success pattern")
    return Login(None, "grep refused the success pattern: it is no extended regular expression")


def note(c: Coordinator, text: str, scope_item: str | None = None) -> None:
    """One `run` journal entry, secrets redacted: a secret-gated ledger refuses a text that holds one whole."""
    c.journal("run", redact_secret_text(text), scope_item=scope_item)


def _some(items: Sequence[str]) -> str:
    return ", ".join(items[:3]) + (f" and {len(items) - 3} more" if len(items) > 3 else "")


# ---------------------------------------------------------------- the gateway


def _gateway(c: Coordinator, d: Path) -> list[Failure]:
    """What keeps the gateway of engagement directory `d` from carrying the run, by its state and the scope. For one
    that only records, the journal says what differs all the same."""
    v6 = [e.value for e in c.eng.scope.in_ if e.kind in REMOTE and ":" in (_target(e)[1] or "")]
    failed = [Failure("gateway", *fault) for fault in GW.faults(d, c.eng.pod)]
    if v6:
        failed.append(Failure("gateway", "IPv6", f"the scope holds {_some(v6)}, and nothing routes IPv6 behind the gateway",
                              "take the IPv6 entries out of the scope, or set pod.gateway to off and make the pod again"))
    if c.eng.pod.gateway == "record" and (said := GW.state(d) or {}).get("ready"):
        asked, way = ((", at public servers first and at the client's for a domain known to be its inside",
                       "a private address is reached by the VPN or not at all; ") if c.eng.pod.vpn else ("", ""))
        note(c, "preflight: the pod's traffic leaves by its gateway, which records and refuses nothing. What differs all the same: "
                f"there is no IPv6; {way}names are answered by the gateway's resolver{asked}; the source address is the gateway's "
                f"({', '.join(said.get('addresses') or ()) or 'none named'}); its proxy stands on the web ports of shared "
                "addresses; the ports that lead in pass it")
    return failed


def _behind(c: Coordinator, ex: ExecService) -> list[Failure]:
    """What keeps the pod from leaving by its gateway. ExecError when the pod cannot be asked."""
    if not GW.behind(ex.inspected(), c.eng.slug):
        return [Failure("gateway", "pod", "the pod does not stand behind its gateway: it is on another network",
                        f"make the pod again: magi pod remove, then {_UP}")]
    if not ex.sh(DEFAULT_ROUTE)[1].strip():
        return [Failure("gateway", "route", "no route: the pod has no default route to its gateway", _UP)]
    return []


def _side(c: Coordinator) -> list[Failure]:
    """What keeps a target's code from running apart, in the side container."""
    if (side := c.aside()) is None:
        return []
    try:
        said = SD.state(side.client, c.eng.slug)
    except POD_FAILURES as e:
        said = f"the side container could not be asked for ({type(e).__name__}: {str(e)[:160]})"
    if said == SD.APART:
        return []
    return [Failure("side container", c.eng.slug, f"{said}: a line that names taken/ is refused", _UP)]


# ---------------------------------------------------------------- reach and egress


def _target(e: ScopeEntry) -> tuple[str, str | None]:
    """The name the scope check knows entry `e` by, and its own address if it has one. The first host address stands for
    a CIDR."""
    if e.kind == "cidr" and (net := network(v := e.value.strip())) is not None:
        return v, str(next(iter(net.hosts()), net.network_address))
    name = hostname(e.host or "")
    return name, str(a) if (a := address(name)) is not None else None


def _probes(ex: ExecService, sc: ScopeCheck, e: ScopeEntry, port: int | None) -> list[R.Probe]:
    """What the reach probe shows of scope entry `e`, one probe per address family: its own address, else the first its
    name resolves to. Behind a gateway the source is the gateway's address. Raises when the pod cannot be asked."""
    name, own = _target(e)
    first: dict[int, str] = {}
    for a in [own] if own else RP.routable(ex.lookup([name]).get(name, (set(), ""))[0]):
        first.setdefault(ipaddress.ip_address(a).version, a)
    if not first:
        return [R.Probe(None, "", None, f"{name} does not resolve in the pod")]
    seen = [(a, RP.look(ex, sc, name, a, port)) for _version, a in sorted(first.items())]
    if ex.gateway is None:
        return [p for _a, p in seen]
    said = GW.state(ex.gateway) or {}
    return [replace(p, source=(GW.source(said, a) or "") if p.source else "") for a, p in seen]


def _routes(c: Coordinator, ex: ExecService, sc: ScopeCheck) -> dict[int, dict[str, list[str]]] | None:
    """Probe the scope entries that name a network target and journal what each showed. Returns, per address family,
    each source address with the entries it is used toward; None when no entry names a network target."""
    entries = [e for e in c.eng.scope.in_ if e.kind in REMOTE]
    if not entries:
        return None
    egress: dict[int, dict[str, list[str]]] = {4: {}, 6: {}}
    for e in entries[:ENTRIES]:
        if c.operator_stopped() or c.roe_hold() is not None:
            break
        seen = _probes(ex, sc, e, None if RW.container(e.value) else R.open_port(map_host(c.store.map, e.value)))
        note(c, f"preflight: reach of {e.value}: " + "; ".join(p.why for p in seen), e.value)
        for p in seen:
            if p.source:
                egress[ipaddress.ip_address(p.source).version].setdefault(p.source, []).append(e.value)
        c.pulse()
    if (more := len(entries) - ENTRIES) > 0:
        note(c, f"preflight: {more} more scope entr{'y' if more == 1 else 'ies'} not probed (the first {ENTRIES} are)")
    return egress


def _held(ex: ExecService) -> set[str]:
    return set(ex.self_addresses())


def _egress(c: Coordinator, egress: Mapping[int, Mapping[str, list[str]]], held: Collection[str]) -> list[Failure]:
    """Journal the pod's egress (`egress`: what `_routes` returned; `held`: the pod's addresses) and compare it with
    `roe.egress_allow`: one failure per source address that it does not list."""
    parts = []
    for version, name in FAMILY.items():
        if egress[version]:
            parts.append(f"{name}: " + ", ".join(f"{src} toward {_some(on)}" for src, on in egress[version].items()))
        else:
            own = sorted(a for a in held if ipaddress.ip_address(a).version == version)
            parts.append(f"{name}: no route toward a scope entry names a source"
                         + (f" (the pod holds {', '.join(own)})" if own else ""))
    note(c, "preflight: the pod's egress (its own source address, before any NAT) — " + "; ".join(parts))
    allow = [egress_net(x) for x in c.eng.roe.egress_allow]
    failed = []
    for version, name in FAMILY.items():
        listed = [n for n in allow if n.version == version]
        for src, on in egress[version].items() if allow else ():
            own = ipaddress.ip_address(src)
            if any(own in n for n in listed):
                continue
            # a private source may be translated on its way, so a list of public addresses says nothing of it
            if listed and not own.is_global and all(n.is_global for n in listed):
                note(c, f"preflight: the address {_some(on)} sees is not known here: {src} is private and may be translated "
                        "on the way, and roe.egress_allow lists public addresses alone, so the two are not compared")
                continue
            failed.append(Failure("egress", src, f"the pod reaches {_some(on)} from {src} ({name}), which roe.egress_allow "
                                                 "does not list", _EGRESS_REMEDY))
    return failed


# ---------------------------------------------------------------- accounts


def covers(c: Coordinator, pc: ProvidedCredential, host: str) -> bool:
    """Whether a target that the entry of `pc` names holds `host`. An entry that names none covers every host."""
    return (sc := login_scope(c.eng, pc)) is None or sc.holds(host)


def checked(c: Coordinator, pc: ProvidedCredential) -> bool:
    """Whether `roe.login_check` logs account `pc` in: a password with a username, for the login form's host. One with
    `login_check: false` is never posted and never taken out of use."""
    lc = c.eng.roe.login_check
    return (lc is not None and pc.type == "password" and bool(pc.username) and pc.login_check
            and covers(c, pc, lc.host))


def _covered(c: Coordinator, entries: Sequence[ProvidedCredential]) -> list[ProvidedCredential]:
    """Those of `entries` that the check logs in, unless they are denied or the ledger does not hold them as
    provided."""
    rows = {x["cred"]: x for x in c.store.state["cred_approvals"]}

    def usable(pc: ProvidedCredential) -> bool:
        row = rows.get(pc.ref)
        return row is not None and row.get("found_on") == LS.PROVIDED_FOUND_ON and not LS.denied(c.store.state, row)

    return [pc for pc in entries if checked(c, pc) and usable(pc)]


def _refusal(c: Coordinator, ex: ExecService, host: str) -> str | None:
    """Why the login form's `host` may not be contacted, None when it may: decided as a worker's destination is, with
    the pod's resolver. A login-only host is refused whatever rule covers it."""
    sc = ScopeCheck.from_engagement(c.eng, rules=c.store.state)
    sc.bind_pod(ex)
    try:
        ips, hosts = destination(host)
    except ValueError as e:
        return str(e)
    if named := next((h for h in [*(t for t, _net in ips), *hosts] if sc.classify(h) == "login-only"), None):
        return f"{named} is a login-only host (scope.login_only): the login check never posts to one"
    v = sc.decide(ips, hosts)
    return None if v is None else v.reason


def _login(ex: ExecService, lc: LoginCheck, pc: ProvidedCredential) -> Login:
    """One login of account `pc` from the pod, its secret named by its path there, never by value."""
    ex.show_browser()
    _code, out, _err = ex.sh(LOGIN_SCRIPT, args=[lc.url, lc.username_field, pc.username or "", lc.password_field,
                                                 evidence_path(pc.ref), lc.success, str(LOGIN_SECONDS)])
    return read_login(out)


async def _paced(c: Coordinator) -> None:
    """Wait for one request of the rate that the engagement's workers share (`roe.rate_limit_rps`), or for the
    operator's stop: a pipeline that an earlier run left may hold the whole rate until its job ends."""
    bucket = rate_bucket(c.eng_dir, c.eng.roe.rate_limit_rps)
    while bucket is not None and not c.operator_stopped() and (wait := bucket.take()):
        await asyncio.sleep(wait)


def _halted(c: Coordinator, pc: ProvidedCredential) -> bool:
    """Whether a stop or the rules of engagement keep the login of `pc` back, which the journal then says."""
    why = "the run was stopped" if c.operator_stopped() else None if (hold := c.roe_hold()) is None else hold.why
    if why is not None:
        note(c, f"preflight: the login check stopped before {pc.label}: {why}")
    return why is not None


async def _logins(c: Coordinator, ex: ExecService, lc: LoginCheck, accounts: Sequence[ProvidedCredential],
                  verdicts: dict[str, Login]) -> Failure | None:
    """Log each of `accounts` in once, filling `verdicts` by credential reference, until a request gives no verdict:
    that failed check is returned, and the rest stay unjudged. A stop or a hold ends it too, and is no failure."""
    terms, write = LG.Terms.of(c.eng.roe, c.owner.lockout_stop), partial(c.apply_many, reraise=(Refused,))
    try:
        if (why := _refusal(c, ex, lc.host)) is not None:
            return Failure("login", lc.host, f"the login check was not run: {why}", _SCOPE_REMEDY)
        for pc in accounts:
            if _halted(c, pc):
                return None
            await _paced(c)
            if _halted(c, pc):      # the wait may outlast the window or the run
                return None
            if (no := LG.reserve(c.store, terms, [LG.own((lc.host,), {pc.username or "": 1}, pc.ref)], write)) is not None:
                note(c, f"preflight: the login check leaves out {pc.label}: {no[1]}")
                continue
            got = await asyncio.to_thread(_login, ex, lc, pc)
            if got.ok is None:
                return Failure("login", lc.host, f"the login check at {lc.url} gave no verdict ({got.why})", _LOGIN_REMEDY)
            verdicts[pc.ref] = got
    except Exception as e:  # noqa: BLE001 - a pod that cannot run the check judges no account
        return Failure("login", lc.host, f"the login check could not run in the pod ({type(e).__name__}: {str(e)[:160]})",
                       _LOGIN_REMEDY)
    return None


def mark(c: Coordinator, ref: str, status: str) -> None:
    """Record provided credential `ref` as `status`."""
    c.apply({"kind": "account.set", "cred": ref, "status": status})


def _settle(c: Coordinator, lc: LoginCheck | None, entries: Sequence[ProvidedCredential],
            accounts: Sequence[ProvidedCredential], verdicts: Mapping[str, Login]) -> list[Failure]:
    """Record what the logins showed, each as the check's outcome at the form's service: an account that did not log in is
    out of use, one failed check each, and one that did, or that the check no longer covers, is in use again. One the
    check did not judge stays as it was."""
    rows = {x["cred"]: x for x in c.store.state["cred_approvals"]}
    covered = {pc.ref for pc in accounts}
    for ref, got in verdicts.items():
        assert lc is not None
        c.apply({"kind": "login.seen", "basis": "check", "cred": ref, "service": f"{lc.port}/tcp", "place": "service",
                 "answers": {"opened" if got.ok else "refused": {lc.host: []}}})
    failed: list[Failure] = []
    for pc in accounts:
        got = verdicts.get(pc.ref)
        if lc is None or got is None or got.ok:
            continue
        # recorded at each failure, so that the ledger tells when the account was last tried (`accounts.given`)
        new = LS.status(c.store.state, rows[pc.ref]) == "approved"
        mark(c, pc.ref, "pending")
        failed.append(Failure("account", pc.ref, f"account {pc.label} ({pc.ref}) did not log in at {lc.url} from the "
                                                 f"pod ({got.why})", _ACCOUNT_REMEDY, new))
    for pc in entries:
        row = rows.get(pc.ref)
        if row and LS.suspected(c.store.state, row) and (pc.ref not in covered
                                                         or (pc.ref in verdicts and verdicts[pc.ref].ok)):
            mark(c, pc.ref, "approved")
            c.log(f"  preflight: {pc.ref} is in use again")
    passed = [pc.label for pc in accounts if (got := verdicts.get(pc.ref)) is not None and got.ok]
    if lc is not None and passed:
        note(c, f"preflight: {len(passed)} provided account(s) logged in at {lc.url}: {', '.join(passed)}")
    return failed


async def check_accounts(c: Coordinator, ex: ExecService, entries: Sequence[ProvidedCredential]) -> list[Failure]:
    """Log in the accounts of `entries` that `roe.login_check` covers and record what came of it. Returns the failed
    checks."""
    lc = c.eng.roe.login_check
    accounts = _covered(c, entries)
    verdicts: dict[str, Login] = {}
    stopped = await _logins(c, ex, lc, accounts, verdicts) if lc is not None and accounts else None
    return ([stopped] if stopped is not None else []) + _settle(c, lc, entries, accounts, verdicts)


def _width(c: Coordinator) -> None:
    """Journal the test accounts of each live host, `ENTRIES` hosts at most."""
    st = c.store.state
    # before the first seed no row names a host: the scope entries that will get one stand in
    hosts = live_hosts(st) or [e.value for e in c.eng.scope.in_ if e.kind in REMOTE and not rowless(e.kind, e.value)]
    for host in hosts[:ENTRIES]:
        note(c, f"preflight: test accounts of {LS.width_line(st, host)}", host)
    if (more := len(hosts) - ENTRIES) > 0:
        note(c, f"preflight: {more} more host(s) not listed (the first {ENTRIES} are)")


# ---------------------------------------------------------------- the preflight


def _unexpanded(c: Coordinator) -> None:
    """Journal and log each `asn` scope entry that covers nothing, as no prefix of it is recorded in its own section."""
    scope, st = c.eng.scope, c.store.state

    def name(section: Literal["in", "out"], entries: list[ScopeEntry]) -> None:
        for e in entries:
            if e.kind == "asn" and not expanded(scope, st, e.value, section):
                text = (f"preflight: scope.{section} {e.value} covers nothing yet: no prefix of it is recorded — "
                        f"magi scope expand {e.value} lists what it announces and records the confirmed prefixes")
                c.log(f"  {text}")
                note(c, text)

    name("in", scope.in_)
    name("out", scope.out)


def _ungated(c: Coordinator) -> None:
    """Journal and log that no gateway stands before the pod, where the owner's file asks for one and the engagement's
    says nothing of it."""
    if c.eng.pod.gateway is not None or c.owner.gateway is None or c.work.contact != "remote":
        return
    network = "pod.network=docker " if gateway_unfit(c.work, c.eng.pod.network) else ""
    text = ("preflight: no gateway stands before the pod, so nothing holds a destination that a program works out or hides: "
            f"`magi set {network}pod.gateway={c.owner.gateway}`, `magi pod remove` (its private workspace goes with it) and "
            "`magi pod up` set one up; `magi set pod.gateway=off` goes without one, and ends this line")
    c.log(f"  {text}")
    note(c, text)


async def preflight(c: Coordinator) -> list[Failure]:
    """Run the checks, journal what they show and return the failed ones. None is made while the rules of engagement
    hold, nor for a kind of work that contacts nothing."""
    if c.work.contact == "none":
        return []
    if (hold := c.roe_hold()) is not None:
        c.log(f"  preflight not run: {hold.why}")
        return []
    _unexpanded(c)
    _ungated(c)
    ex = c.exec()
    sc = ScopeCheck.from_engagement(c.eng, rules=c.store.state)
    failed = [*(_gateway(c, ex.gateway) if ex.gateway else []), *_side(c)]
    try:
        if ex.gateway:
            failed += _behind(c, ex)
        if (egress := _routes(c, ex, sc)) is not None:
            failed += _egress(c, egress, _held(ex))
    except POD_FAILURES as e:
        failed.append(Failure("routes", "pod", f"the pod could not be asked for its routes ({type(e).__name__}: "
                                              f"{str(e)[:160]}), so its egress was not read, and reach only as far as the "
                                              "journal tells", _ROUTES_REMEDY))
    if not c.operator_stopped():
        failed += await check_accounts(c, ex, c.eng.roe.provided_credentials)
        _width(c)
    for f in failed:
        note(c, f"preflight: {f.why}")
    return failed
