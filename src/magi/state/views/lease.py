"""The lines of a spawn brief on the test accounts in use on the row's host. docs/architecture/tracks.md (Test accounts)
tells how rows share them."""
from __future__ import annotations

from .. import leases as LS
from .. import tracks as TR
from ..secret_gate import shown_cred


def lease_brief(st: dict, si: str) -> list[str]:
    """A live row's account lines, each account by its reference (`secret_gate.shown_cred`). A repository and its
    surfaces lease no account, so their briefs name none."""
    if TR.row_kind(st, si) != TR.LIVE:
        return []
    have = LS.accounts(st, si)
    return [*_exclusive_lines(st, si), *_owned_lines(st, si),
            *(_shared_line(c) for c in have if LS.state(st, c) == LS.SHARED),
            *(_single_line(st, si, c) for c in have if LS.state(st, c) == LS.SINGLE)]


def _account_name(c: dict) -> str:
    ref, who = shown_cred(c)
    return f"{ref} ({c.get('type') or 'password'}{who})"


def _exclusive_lines(st: dict, si: str) -> list[str]:
    """The exclusive accounts `si` holds, or when it holds none, those of its host's pool."""
    if held := LS.held(st, si):
        return [*(f"  ACCOUNT LEASE: {_account_name(c)} — a test account this session holds alone; the host's other "
                  "rows hold their own: use no exclusive account but the ones you lease (the harness refuses the "
                  "rest). One login challenge is live per account: log in once, and if its code or token expires, "
                  "hand back `blocked_on` it — never trigger a second login" for c in held),
                ("  `lease_account` takes another free test account of this host when the track needs a second "
                 "identity (a limit applies); release is automatic when the session ends")]
    pool = LS.pool(st, si)
    if not pool:
        return []
    return [("  TEST ACCOUNTS of this host (exclusive, none leased by you): to log in, first take a free one with "
             "lease_account(cred=…) — the harness refuses an exclusive account you do not hold; it is released when "
             "your session ends. One login challenge is live per account: never log in as an account another row "
             "holds"), *(f"  - {_account_name(c)} — {_pool_standing(st, c)}" for c in pool)]


def _pool_standing(st: dict, c: dict) -> str:
    """Where exclusive account `c` stands for a row that does not hold it."""
    if rows := LS.draining(st, c):
        return f"marked exclusive, free once {', '.join(rows)} have ended"
    return f"leased to {who}" if (who := LS.holder(st, c)) else "free"


def _owned_lines(st: dict, si: str) -> list[str]:
    """The test accounts `si` created and has not given to the other rows."""
    return [f"  OWN TEST ACCOUNT: {_account_name(c)} — you created it: yours alone, with its sessions, until you give "
            f"it to the other rows with record_cred(cred={shown_cred(c)[0]!r}, common=true)" for c in LS.owned(st, si)]


def _shared_line(c: dict) -> str:
    return (f"  SHARED: {_account_name(c)} — log in for yourself, once, and keep your session across your stages (name "
            "its file in your notes); log in again only when it is dead; never log out")


def _single_line(st: dict, si: str, c: dict) -> str:
    ref = shown_cred(c)[0]
    recorded = ", ".join(shown_cred(x)[0] for x in LS.sessions(st, c)) or "none yet"
    who = LS.holder(st, c)
    turn = ("; you hold its login turn: log in and record the session" if who == si
            else f"; {who} is logging in" if who else "")
    return (f"  SINGLE-SESSION: {_account_name(c)} — one login at a time. Recorded session: {recorded}. Use it. Only "
            f"when it is dead: lease_account(cred={ref!r}), check it again, log in, record it. Never log out, never "
            f"refresh a token without the login turn{turn}")
