"""The shape of the guards a worker's call passes (docs/architecture/worker-tools.md, "Checks before a call runs"). Each is a
module of three functions, which `WorkerContext` runs:
- `read` takes what the guard decides by from the pod and from the ledger, at one head of it; None when the text holds
  nothing the guard decides.
- `decided` rules on that alone and asks neither the ledger nor the pod.
- `record` writes what the ruling leaves and returns the refusal, "" for none. A refused ruling is recorded at once, a
  passing one once the call's last check has passed, so a refused call uses no credential and no approval.
The write's own admission decides what the read only advises: an approval is used once, and no gate opens on one decided
since the read. A refusal that asks gates waits for the answer to each; when all are approved the guard reads again."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Protocol, runtime_checkable


@dataclass(frozen=True)
class Ask:
    """The gate a refusal asks for: its `gate.open`, and the open gate that the read found asking the same (`found`), so that
    `record` writes no second one."""
    event: Mapping[str, Any]
    found: Mapping[str, Any] | None = None

    @property
    def asked(self) -> bool:
        return self.found is not None

    @property
    def gate(self) -> Mapping[str, Any]:
        """The gate whose answer the refused call waits for."""
        return self.event if self.found is None else self.found


class Ruling(Protocol):
    """What a guard's `decided` rules of its read."""
    @property
    def refused(self) -> bool: ...


@runtime_checkable
class Asking(Ruling, Protocol):
    """The ruling of a guard whose refusal asks gates: a refused call waits for the answer to each of `asks`."""
    @property
    def asks(self) -> tuple[Ask, ...]: ...


class Guard[R: Ruling](Protocol):
    def read(self, ctx: Any, text: Any, /) -> object: ...

    def decided(self, ctx: Any, got: Any, /) -> R: ...

    def record(self, ctx: Any, ruling: R, /) -> str: ...
