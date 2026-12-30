"""Every projection equals its reference on the 4x ledger after one event of each apply path, and no apply
rebuilds one (ADR-0034 part 5); toy projections (`fixtures.projections`) stand for the registered ones. The
change feed names every row that differs since the cursor before the event."""
import shutil

import scale_paths as SP
from fixtures.changes import observed, unnamed
from fixtures.projections import holds, registered
from scale_work import Work

APPLIES = [getattr(SP, name) for name in sorted(vars(SP)) if name.startswith("apply_")]


def test_every_projection_equals_its_reference_after_each_apply_path_at_4x_and_no_apply_rebuilds_one(ledgers, tmp_path):
    root = tmp_path / "engagements"
    shutil.copytree(ledgers(4), root)
    env = SP.Env(root, 4)
    try:
        with registered():
            with Work() as opened:
                _ = env.store
            assert opened["projection_rebuilds"] == 1
            holds(env.store)
            with env.store.pinned() as cursor:
                then = observed(env.store)
            for i, builder in enumerate(APPLIES, 2):
                path = builder(env)
                if path.before:
                    path.before(i)
                with Work() as work:
                    path.call(i)
                if path.after:
                    path.after(i)
                assert work["projection_rebuilds"] == 0, builder.__name__
                holds(env.store)
                with env.store.pinned():
                    ch, now = env.store.changes(cursor), observed(env.store)
                assert not ch.whole and ch.at[1] > cursor[1] and unnamed(ch, then, now) == [], builder.__name__
                cursor, then = ch.at, now
    finally:
        env.close()
