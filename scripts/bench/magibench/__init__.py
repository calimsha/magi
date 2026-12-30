"""The bench: a scorer that reads a finished engagement and writes one record, and a pilot runner that the operator
launches to run one challenge once. Only `pilot` runs anything; the rest reads ledgers and files and touches no Docker,
pod or model. `scripts/bench/README.md` describes both.
"""
