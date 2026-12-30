"""What the scope-check tests share: small scope checks and readers of their verdicts."""
from fixtures.frozen import frozen_cfg
from fixtures.scope import scope_check

from magi.exec.scope import ScopeCheck, Verdict

CFG = frozen_cfg()


def reason(sc: ScopeCheck, command: str) -> str | None:
    """Why `command` is out of scope, or None when every destination is allowed."""
    v = sc.verdict(command)
    return v.reason if v else None


def refusal(v: Verdict | None) -> tuple[str, bool] | None:
    """What a verdict refuses: the destination, and whether it is explicitly out of scope (scope.out or an operator
    deny)."""
    return (v.host, v.explicit) if v else None


def blocked(sc: ScopeCheck, command: str) -> tuple[str, bool] | None:
    return refusal(sc.verdict(command))


def mention_check() -> ScopeCheck:
    return scope_check("host 10.10.11.5", "host box.htb", out=["host 10.10.0.250"])


def box_check() -> ScopeCheck:
    return scope_check("host 10.0.0.1")


positions_check = mention_check       # the same scope: 10.10.11.5 and box.htb in, 10.10.0.250 out
