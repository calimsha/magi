"""The programs the harness hands to the pod, each a file of its own that a step of a scan or a tool names by its stem.

They run on the pod's `python3`, the older of its two being 3.11 (the one a scan's job gets; a plain `sh -c` gets 3.13), and
import the standard library alone, since the pod holds nothing of magi. No program imports another: one that needs another's
function is given its path, as the mail census is given `asks_dns`."""
from collections.abc import Mapping
from pathlib import Path

PROGRAMS: Mapping[str, Path] = {p.stem: p for p in sorted(Path(__file__).parent.iterdir())
                                if p.suffix in (".py", ".jq") and p.name != "__init__.py"}
