"""A gate is built with the ask its kind spec declares (`state.gate_ask.gate`)."""

import pytest

from magi.state.models import GateKind


def test_a_kind_spec_and_an_ask_that_disagree_are_an_error_and_ones_that_agree_are_not():
    from dataclasses import dataclass

    from magi.state import gate_ask as GA

    @dataclass
    class Spec:
        name: str
        policy: GateKind

    spec = Spec("ask-x", "operator")
    assert GA.gate(spec, "h", "s", ask="ask-x")["ask"] == "ask-x"
    with pytest.raises(TypeError, match="ask-y"):
        GA.gate(spec, "h", "s", ask="ask-y")
    plain = Spec("noise", "noise")
    with pytest.raises(TypeError):
        GA.gate(plain, "h", "s", ask="ask-y")
