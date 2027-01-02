"""The flat paths' pinned counts, `PINS[path][count] = (at 1x, at 4x)`: SQL statements, JSON parses, bounded log
rows and decoded rows. A count above its pin fails the path's test, one below prints a line to lower it. Raising
a pin needs the operator's word."""

PINNED = ("sql", "json", "paged", "decoded")

PINS: dict[str, dict[str, tuple[int, int]]] = {
    "apply_map_upsert_host_new": {"sql": (23, 23), "json": (0, 0), "paged": (0, 0), "decoded": (0, 0)},
    "apply_map_upsert_host_existing": {"sql": (32, 32), "json": (4, 4), "paged": (0, 0), "decoded": (10, 10)},
    "apply_inventory_upsert": {"sql": (16, 16), "json": (0, 0), "paged": (0, 0), "decoded": (0, 0)},
    "apply_coverage_seed": {"sql": (17, 17), "json": (0, 0), "paged": (0, 0), "decoded": (0, 0)},
    "apply_coverage_close": {"sql": (36, 36), "json": (2, 2), "paged": (0, 0), "decoded": (5, 5)},
    "apply_coverage_close_bound": {"sql": (37, 37), "json": (2, 2), "paged": (0, 0), "decoded": (5, 5)},
    "apply_coverage_review_bound": {"sql": (17, 17), "json": (0, 0), "paged": (0, 0), "decoded": (0, 0)},
    "apply_finding_add_new": {"sql": (17, 17), "json": (0, 0), "paged": (0, 0), "decoded": (0, 0)},
    "apply_finding_add_instance": {"sql": (30, 30), "json": (0, 0), "paged": (0, 0), "decoded": (1, 1)},
    "apply_gate_open": {"sql": (17, 17), "json": (0, 0), "paged": (0, 0), "decoded": (0, 0)},
    "apply_gate_decide": {"sql": (17, 17), "json": (0, 0), "paged": (0, 0), "decoded": (0, 0)},
    "apply_gate_use": {"sql": (24, 24), "json": (2, 2), "paged": (0, 0), "decoded": (0, 0)},
    "apply_cred_set_new": {"sql": (25, 25), "json": (4, 4), "paged": (0, 0), "decoded": (10, 10)},
    "apply_cred_set_existing": {"sql": (26, 26), "json": (4, 4), "paged": (0, 0), "decoded": (10, 10)},
    "apply_handler_spawn": {"sql": (33, 33), "json": (0, 0), "paged": (0, 0), "decoded": (0, 0)},
    "apply_handler_return": {"sql": (32, 32), "json": (3, 3), "paged": (0, 0), "decoded": (5, 5)},
    "apply_handler_resume": {"sql": (31, 31), "json": (1, 1), "paged": (0, 0), "decoded": (0, 0)},
    "apply_coverage_decompose": {"sql": (23, 23), "json": (0, 0), "paged": (0, 0), "decoded": (0, 0)},
    "apply_journal": {"sql": (11, 11), "json": (0, 0), "paged": (0, 0), "decoded": (0, 0)},
    "apply_steer": {"sql": (16, 16), "json": (0, 0), "paged": (0, 0), "decoded": (0, 0)},
    "apply_attempt": {"sql": (14, 14), "json": (0, 0), "paged": (0, 0), "decoded": (0, 0)},
    "coordinator_tick": {"sql": (223, 223), "json": (1, 1), "paged": (0, 0), "decoded": (0, 0)},
    "admit_spawn": {"sql": (5, 5), "json": (0, 0), "paged": (0, 0), "decoded": (0, 0)},
    "admit_resume": {"sql": (7, 7), "json": (0, 0), "paged": (0, 0), "decoded": (0, 0)},
    "worker_context": {"sql": (12, 12), "json": (1, 1), "paged": (0, 0), "decoded": (0, 0)},
    "check_scope_plain": {"sql": (6, 6), "json": (0, 0), "paged": (0, 0), "decoded": (0, 0)},
    "check_scope_names_credential": {"sql": (17, 17), "json": (0, 0), "paged": (0, 0), "decoded": (0, 0)},
    "guard_bulk_delete": {"sql": (16, 16), "json": (0, 0), "paged": (0, 0), "decoded": (0, 0)},
    "evidence_of_row": {"sql": (14, 14), "json": (4, 4), "paged": (0, 0), "decoded": (6, 6)},
    "named_rights_of_a_row": {"sql": (19, 19), "json": (8, 8), "paged": (0, 0), "decoded": (4, 4)},
    "named_uses_of_a_session": {"sql": (13, 13), "json": (20, 20), "paged": (0, 0), "decoded": (10, 10)},
    "named_login_counted_and_written": {"sql": (35, 35), "json": (10, 10), "paged": (0, 0), "decoded": (14, 14)},
    "waits_after_a_login": {"sql": (27, 27), "json": (5, 5), "paged": (1, 1), "decoded": (2, 2)},
    "waits_after_a_map_write": {"sql": (19, 19), "json": (1, 1), "paged": (0, 0), "decoded": (0, 0)},
}
