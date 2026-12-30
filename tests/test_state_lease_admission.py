"""The admission of a lease outside a write reads the lease index of the snapshot its caller hands it (ADR-0034 phase
4, `fold/leases.py::_lease_admit`)."""

import pytest
from fixtures.ledger_seed import ALICE, mk, on_one_host, provided

from magi.state import EventStore, Refused
from magi.state import leases as LS

HOST = "10.0.0.5"


def _lease(cred: str, si: str) -> dict:
    return {"kind": "account.lease", "cred": cred, "scope_item": si}


def _rows(s: EventStore) -> tuple[str, str]:
    """Two rows of `HOST`."""
    first, other = on_one_host(s, HOST)
    return first, other


def test_an_admission_outside_a_write_reads_the_lease_index_of_the_snapshot_it_is_handed(tmp_path):
    """`EventStore.admitted` decides by the snapshot its caller holds, never by the lease index kept for a later
    head."""
    s = mk(tmp_path)
    first, other = _rows(s)
    provided(s, "alice", on=HOST, sharing=LS.EXCLUSIVE)
    held = s.snapshot()
    s.apply(_lease(ALICE, first))
    provided(s, "bob", on=HOST, sharing=LS.EXCLUSIVE)
    assert s.admitted(*held, _lease(ALICE, other)).scope_item == other
    with pytest.raises(Refused, match=f"is leased to {first}"):
        s.admitted(*s.snapshot(), _lease(ALICE, other))
