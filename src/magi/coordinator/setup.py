"""What runs a run, as its `run.start` records it (`started`): the installed code, each part of `content/`, each role's
chain and each binding one names, harness.yaml's other keys, the engagement's settings in force and how the run was
launched. Each has a name and the digest of its value, so two runs are compared name by name; what is safe to read (a
chain's bindings, a model, a number, a choice) stands beside its digest. No other value is recorded: one may hold a path
of this machine or a secret."""
from __future__ import annotations

import hashlib
import json
from functools import cache
from pathlib import Path
from typing import Any

from magi.engagement.settings import SPECS, Effective
from magi.fileio import tree_sha256
from magi.redaction import looks_like_secret

SHOWN = 12        # the hex digits of a digest a record keeps
# harness.yaml's sections that shape no run, and those recorded under names of their own
_APART = frozenset({"version", "web", "roles", "bindings", "budgets"})


def _short(digest: str) -> str:
    """`digest` as a record names it: its prefix tells the secret gate it is no bare token (`gates.PIPELINE_DIGEST`)."""
    return f"sha256:{digest[:SHOWN]}"


@cache
def _code() -> str:
    """The code this process runs, read once: the package, without the web client."""
    return _short(tree_sha256(Path(__file__).resolve().parents[1], skip=("web/client",)))


def _content(content: Path) -> dict[str, str]:
    return {f"content/{p.name}": _short(tree_sha256(p) if p.is_dir() else hashlib.sha256(p.read_bytes()).hexdigest())
            for p in content.iterdir() if not p.name.startswith((".", "__"))}


def _word(key: str, value: Any) -> str | None:
    """The value of setting `key` as a record shows it: a number, a switch or one of the setting's choices."""
    return str(value) if isinstance(value, (bool, int, float)) or value in SPECS[key].choices else None


def _plain(name: str) -> bool:
    """Whether a record may show `name`: it reads as no secret, which a ledger that gates them would refuse the whole
    record for, and it is no model a local server names by its file."""
    return looks_like_secret(name) is None and "//" not in name


def started(eff: Effective, content: Path, **launch: Any) -> dict[str, Any]:
    """The `run.start` of a run under settings `eff` and the content tree `content`, launched with `launch`."""
    cfg = eff.cfg
    roles = {r: v or {} for r, v in (cfg.get("roles") or {}).items()}
    chains = json.dumps(roles)
    bindings = {b: v or {} for b, v in (cfg.get("bindings") or {}).items() if json.dumps(b) in chains}
    settings = {k: s.value for k, s in eff.settings.items() if not k.startswith("roles.")}
    values = {**{f"role {r}": v for r, v in roles.items()}, **{f"binding {b}": v for b, v in bindings.items()},
              **{f"harness {s}.{k}": v for s, keys in cfg.items() if s not in _APART for k, v in (keys or {}).items()},
              **{f"setting {k}": v for k, v in settings.items()}, **{f"launch {k}": v for k, v in launch.items()}}
    names = {**{f"role {r}": " > ".join(filter(None, (v.get("binding"), *(v.get("fallback") or ())))) for r, v in roles.items()},
             **{f"binding {b}": " ".join(filter(None, (v.get("model"), v.get("thinking")))) for b, v in bindings.items()},
             **{f"setting {k}": _word(k, v) for k, v in settings.items()}}
    digests = {k: _short(hashlib.sha256(json.dumps(v, sort_keys=True, default=str).encode()).hexdigest())
               for k, v in values.items()}
    return {"kind": "run.start", "digests": {"code": _code(), **_content(content), **digests},
            "names": {k: n for k, n in names.items() if n and _plain(n)}}
