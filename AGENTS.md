# Working on MAGI

## One home per decision

Every check, matcher, parser, reader and writer has one home: the lowest package layer that needs it, a leaf such as `addresses.py` when every layer does. [`docs/architecture/packages.md`](docs/architecture/packages.md) gives the layer order, which `tests/test_layering.py` enforces.

1. Before writing a check, reader or writer, search for the one that already answers the question, by behaviour rather than by name, and call it.
2. When that home sits above your layer, move it down to the lowest layer that needs it, point its old callers at it, and keep their layer-specific rules in them. The move is part of your change.
3. Your caller adds only its own layer's rules around the shared call: operator rules at command time, fail-closed reads in the ledger, confirmation in the UI.
4. A second save path for a file or record goes through the writer that takes its lock and validates inside it.
5. When the shared decision guards a security property, add a test that its callers agree on a fixed set of inputs.

The finish line: one function answers the question, and every caller reaches it.
