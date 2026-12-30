"""Which pins a newer stable release has passed."""
from __future__ import annotations

from dataclasses import dataclass
from functools import partial
from pathlib import Path
from typing import Literal

from ..provisioning import MANIFEST, PROVISION_SCRIPT, ToolSpec, manifest
from .script import Refused, read_pin, source
from .upstream import FetchError, RateLimited, fetch, version_key


@dataclass(frozen=True)
class Drift:
    """A pinned tool against its upstream."""
    id: str
    pinned: str
    latest: str | None                                  # the latest stable release; None when it is not known
    status: Literal["behind", "current", "unknown"]     # behind: a newer stable release exists
    reason: str = ""                                    # why it is unknown


def drift(repo: Path) -> list[Drift]:
    """Each entry of `repo`'s manifest against its upstream, but for the apt entries, which follow no release. It writes
    nothing, and asks each entry's listing host alone."""
    script = (repo / PROVISION_SCRIPT).read_text(encoding="utf-8")
    return [_drift(spec, script) for spec in manifest(repo / MANIFEST).values() if spec.method != "apt"]


def _drift(spec: ToolSpec, script: str) -> Drift:
    try:
        pin = read_pin(spec)
    except Refused as e:
        return Drift(spec.id, "-", None, "unknown", str(e))
    try:
        src = source(spec, pin, script)
        best = src.latest(src.releases(partial(fetch, hosts=(src.host,))))
    except (Refused, RateLimited) as e:
        return Drift(spec.id, pin.shown, None, "unknown", str(e))
    except FetchError as e:
        return Drift(spec.id, pin.shown, None, "unknown", f"upstream unreachable: {e}")
    have = version_key(pin.version, pep440=src.pep440) if pin.version else None
    if have is None:
        return Drift(spec.id, pin.shown, best.version if best else None, "unknown",
                     f"the pin {pin.shown} is no release number")
    if best is None:
        return Drift(spec.id, pin.shown, None, "unknown", "no stable release")
    newer = (version_key(best.version, pep440=src.pep440) or have) > have
    return Drift(spec.id, pin.shown, best.version, "behind" if newer else "current")
