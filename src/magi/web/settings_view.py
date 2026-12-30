"""The rows of the settings pages. A setting of an engagement and one of harness.yaml have the same shape (`row`): the
control with what it may name, the value in force, its default and where the value comes from. `settings_groups` is an
engagement's Settings tab."""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import replace
from types import SimpleNamespace
from typing import Any, cast

from magi.commands import REGISTRY
from magi.commands.core import Candidate, Ctx, Given, drawn
from magi.commands.core import candidates as named
from magi.config.control import Control
from magi.config.defaults import value_at
from magi.engagement.settings import GROUPS, SPECS, Effective

# shown beside the uploader that sets them, not as rows
VPN_KEYS = ("pod.vpn", "pod.vpn_auth")


def candidates(c: Control, cfg: Mapping[str, Any], given: Given) -> list[Candidate]:
    """What control `c` may name under the harness configuration `cfg`, with the values `given` beside it."""
    # the readers of what a setting may name ask their context for the configuration alone
    return named(c.of, cast(Ctx, SimpleNamespace(cfg=lambda: cfg)), given)


def row(key: str, c: Control, found: list[Candidate], value: Any, default: Any, *, is_set: bool, origin: str) -> dict[str, Any]:
    """One setting as the page shows it. `value` is the one in force, `is_set` whether the file the page edits holds it,
    and `origin` a word of `setting-origin` in web/words.json."""
    return {"key": key, "control": drawn(c), "candidates": [vars(x) for x in found], "value": value, "default": default, "set": is_set,
            "origin": origin}


def differing(section: str, rows: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """The rows of `section` that are set to another value than their default."""
    return [{"section": section, **r} for r in rows
            if r["set"] and not r["control"]["required"] and r["value"] != r["default"]]


def setting_row(eff: Effective, key: str) -> dict[str, Any]:
    """Setting `key` of an engagement as a row, with whether the `set` command asks to confirm it. A default that no
    file states is told as the built-in one, which the settings themselves count as harness.yaml's."""
    s, c = eff.get(key), replace(SPECS[key], choices=eff.choices(key))
    builtin = s.origin == "harness" and value_at(eff.cfg, SPECS[key].path) is None
    set_cmd = REGISTRY["set"]
    return {**row(key, c, candidates(c, eff.cfg, {}), s.value, s.default, is_set=s.origin == "engagement",
                  origin="default" if builtin else s.origin),
            "confirm": set_cmd.level(set_cmd.parse({"key": key, "value": "-"})) != "none"}


def settings_groups(eff: Effective) -> list[dict[str, Any]]:
    """The Settings tab's groups: a card for each role in Models, one card in any other group. A setting that the kind
    of work does not take is left out."""
    groups = []
    for gid, title in GROUPS.items():
        cards: dict[str, list[dict[str, Any]]] = {}
        for k, sp in SPECS.items():
            if sp.group == gid and k in eff.settings and k not in VPN_KEYS:
                cards.setdefault(sp.path[1] if gid == "models" else title, []).append(setting_row(eff, k))
        if cards:
            groups.append({"id": gid, "title": title, "cards": [{"title": t, "rows": rows} for t, rows in cards.items()]})
    return groups
