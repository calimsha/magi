"""The refusals of the ledger. Most stand for a record that another writer made since the caller read the ledger, found
in the write's own transaction. The module imports nothing from `magi`, so any module can import it at its head."""
from typing import Any


class Refused(Exception):
    """A mutation that must not reach the log. The message is the reason."""


class QuestionPending(Refused):
    """The planner's question to the operator while another of its questions is pending: it asks one at a time."""


class StaleHandBack(Refused):
    """A close or a verdict review of a hand-back that is no longer the row's last with a coverage verdict: the later
    one was neither cleared nor judged, and owes a review of its own."""


class ApprovalSpent(Refused):
    """A use of an approval that covers one use, when none is left: another use took it, or the pipeline gate was opened
    again, whose approvals a use that names the earlier opening does not take."""


class StatementDenied(Refused):
    """The gate of an ask whose approval covers one run of a command (`gate_table.ONCE`), or its use, when the operator
    denied one of its statements on its row. The denied `statements` are refused for good."""

    def __init__(self, message: str, statements: tuple[str, ...]) -> None:
        super().__init__(message)
        self.statements = statements


class SeedDenied(Refused):
    """A pipeline's gate or its use, when the operator denied a gate of its step on any row. The denial is final for the
    seed: no gate of it opens and no approval of it is used."""


class ApprovalLeft(Refused):
    """The gate of such an ask opened again while an approval of it is left unused: the opening would take that approval
    back. The command, sent again, passes on it."""


class GateDecided(Refused):
    """An opening of a `gate` that is decided and still open: it would set the gate pending again and drop the decision,
    a denial too, before the coordinator ran it."""

    def __init__(self, message: str, gate: dict[str, Any]) -> None:
        super().__init__(message)
        self.gate = gate


class UseDecided(Refused):
    """A `cred-use` gate for a credential whose use is decided or no gate's to decide. `denied`: its use is denied, a
    hard block; else the caller decides the use again on a fresh reading of the ledger."""

    def __init__(self, message: str, denied: bool) -> None:
        super().__init__(message)
        self.denied = denied


class UseAsked(Refused):
    """A `cred-use` gate for a credential that the open `gate` asks about already, on another row or under another step,
    or whose own row and step another open `gate` holds."""

    def __init__(self, message: str, gate: dict[str, Any]) -> None:
        super().__init__(message)
        self.gate = gate


class AccountLeased(Refused):
    """The coordinator's change of how rows share an account that a row's lease holds: it stays as it is until that row
    gives it back."""
