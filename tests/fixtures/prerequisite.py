"""A hand-back blocked on a prerequisite, and the operator's answer to it."""
from typing import Any

from fixtures.coordinator import handback

VPN = "the lab VPN profile: every service of 10.0.0.5 sits behind it"
ANSWER = "evidence/lab.ovpn is in the pod: openvpn --config /workspace/evidence/lab.ovpn"


def _blocked(**stage: Any) -> dict:
    """A handler's answer blocked on `VPN`; `stage` is the next stage to run once it is provided."""
    return handback("the services sit behind a VPN", blocked_on=VPN, **stage)
