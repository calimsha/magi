"""What jsluice read in the scripts a crawl kept, as the pipelines leave it: two formats, a JSON object a line.

`jsluice-secrets` is what `jsluice secrets` found. The pipeline deletes each value and the object around it in the
pod, and the parser reads only the kind, the severity, the script's file and the URL it was served at. A fact names
the script, for whoever opens it to say whose key it is.

`script-requests` counts what a host's scripts ask for (the pass `counts` of `exec/programs/crawl.jq`), in one
fact of that host, `scripts`. A host its scripts name is a word of the fact alone: no row, no asset and no scope."""
from __future__ import annotations

import json
import re

from magi.state import models as M

from . import web as W
from .trufflehog import FACTS_CAP, UNVERIFIED, host_dir

_FILE = re.compile(r"[A-Za-z0-9._/-]{1,200}/scripts/([A-Za-z0-9._:-]+)/[0-9]+\.js")
_KIND = re.compile(r"[A-Za-z][A-Za-z0-9]{0,39}")
_SEVERITIES = frozenset({"info", "low", "medium", "high"})
NAMED_CAP = 20          # the other hosts a `scripts` fact names


def parse_jsluice_secrets(text: str, *, source: str, confidence: M.Confidence = "low") -> list[dict]:
    """A line of another shape is skipped and refuses nothing."""
    hosts: dict[str, dict[str, None]] = {}
    for line in text.splitlines():
        try:
            row = json.loads(line)
        except (ValueError, RecursionError):
            continue
        if not isinstance(row, dict):
            continue
        kind, severity, name = (str(row.get(key)) for key in ("kind", "severity", "filename"))
        script = _FILE.fullmatch(name)
        host = host_dir(script[1]) if script is not None else None
        if host is not None and _KIND.fullmatch(kind) and severity in _SEVERITIES:
            hosts.setdefault(host, {})[W.value_text(f"unverified {kind} ({severity}): {name}") + W.place_text(row.get("url"))] = None
    return [M.MapUpsertHost(host=host, tags=[UNVERIFIED], source=source, confidence=confidence, facts=[
        M.FactSpec(what="leaked secret", value=value, method="jsluice") for value in [*values][:FACTS_CAP]]
    ).model_dump(exclude={"actor"}, exclude_none=True) for host, values in sorted(hosts.items())]


def parse_script_requests(text: str, *, source: str, confidence: M.Confidence = "medium") -> list[dict]:
    """A host that is neither a name nor an address is left out. A line of another shape refuses the file."""
    facts: dict[str, M.FactSpec] = {}
    for row in W.json_lines(text, "script requests"):
        host = _host(W.field(row, "scripts_of", str, required=True))
        counted = [W.size_text(key, W.field(row, key, int, required=True)) for key in ("requests", "endpoints", "hosts")]
        named = [name for name in map(_host, W.strings(row, "named")[:NAMED_CAP]) if name]
        # `cut`: a script was cut or the reading was stopped, so the numbers are of what was read
        value = " ".join(filter(None, (", ".join(counted), W.list_text(named)))) + (", cut" if row.get("cut") is True else "")
        if host is not None:
            facts[host] = M.FactSpec(what="scripts", value=value, method="jsluice")
    return [M.MapUpsertHost(host=host, source=source, confidence=confidence, facts=[fact])
            .model_dump(exclude={"actor"}, exclude_none=True) for host, fact in facts.items()]


def _host(name: str) -> str | None:
    try:
        return W.map_host(name)
    except ValueError:
        return None
