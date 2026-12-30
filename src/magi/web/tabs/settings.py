"""The Settings tab: an engagement's settings by group, its scope, its provided credentials, its files and the danger
zone. `page_model` is the whole tab at once. The pod's status and commands are the `pod` fragment's, since they ask
Docker."""
from __future__ import annotations

import shlex
from collections.abc import Iterable
from functools import partial
from typing import Any

from magi.config.paths import host_path
from magi.engagement.models import Engagement
from magi.engagement.settings import live_key, taken
from magi.exec import gateway as GW
from magi.runtime.plumbing import served_of
from magi.state import closures as CL
from magi.state import receipts as RC
from magi.state.fold.control import SETTINGS
from magi.state.runs import WORKING
from magi.state.views import viewed

from ..settings_view import VPN_KEYS, differing, setting_row, settings_groups
from ..viewmodels import pod_job
from . import SUBTABS, Fragment, TabView

PAGES = ("files", "danger")
# the registry commands the tab's sections run
COMMANDS = ("set", "reset", "scope-add", "scope-import", "scope-remove", "scope-rule", "cred-add", "cred-remove", "pod-up", "pod-down",
            "pod-remove", "pod-vpn", "archive", "delete")


def _entries(entries) -> list[dict[str, Any]]:
    return [{"id": f"{e.kind}:{e.value}", "kind": e.kind, "value": e.value, "note": e.note or "", "commit": e.commit,
             "first": e.first}
            for e in entries]


def _rules(rules: list[dict], scope_in: list[dict], scope_out: list[dict], closed: Iterable[CL.Group]) -> list[dict[str, Any]]:
    """The ledger's scope rules. `listed` and `entry` name the entry of engagement.yaml that stays when the rule is
    removed; `group`: the hosts of a closed group, which the removal opens together."""
    from magi.engagement.loader import scope_entry_for
    from magi.state.fold.scope import scope_id
    listed = {scope_id(e["kind"], e["value"]): (section, e["id"])
              for section, entries in (("in", scope_in), ("out", scope_out)) for e in entries}
    groups = {h: list(g.hosts) for g in closed for h in g.hosts}
    out = []
    for r in rules:
        try:
            e = scope_entry_for(str(r.get("host")), "")
        except ValueError:
            hit = None
        else:
            hit = listed.get(scope_id(e.kind, e.value))
        out.append({**r, "listed": hit[0] if hit else None, "entry": hit[1] if hit else None,
                    "group": groups.get(str(r.get("host")), [])})
    return out


def _provided(eff) -> list[dict[str, Any]]:
    """The provided credentials as the page lists them. `ref` is the pod's copy; no page is sent the secret itself."""
    return [{"label": c.label, "name": c.name, "username": c.username, "type": c.type, "ref": c.ref, "use": c.use,
             "role": c.role, "sharing": c.sharing, "targets": list(c.targets)} for c in eff.eng.roe.provided_credentials]


def _marks(v: TabView, eng: Engagement) -> tuple[dict[str, dict[str, Any]], str | None]:
    """The marks of each setting the ledger records, by key, and why a live run keeps its previous settings, None while
    it does not."""
    co = v.ctx.runs.status(v.d)
    launched: dict[str, int] = {}       # by worker, the position its session was launched at; 0 where none is recorded
    if co["alive"]:
        for r in v.st.runs.sessions():
            if r["status"] == WORKING and r.get("session_id"):
                served = served_of(v.d, r["worker_id"], r["session_id"]) or {}
                launched[r["worker_id"]] = max(int(served.get("scope_at") or 0), int(served.get("settings_at") or 0))
    marks = RC.setting_marks(v.st.projected(SETTINGS).positions(), RC.settings_applied(v.st.log),
                             RC.session_reads(v.state, launched), live_key,
                             partial(taken, gateway=GW.follows(v.d, eng.pod)))
    return marks, (co.get("settings_kept") or None) if co["alive"] else None


def _subs(groups: list[dict[str, Any]]) -> dict[str, str]:
    """The sections this engagement has, in order: the groups its work takes, then Files and Danger zone."""
    ids = {g["id"] for g in groups}
    return {k: t for k, t in SUBTABS["settings"].items() if k in ids or k in PAGES}


def page_model(v: TabView) -> dict[str, Any]:
    """The whole tab at once. A row's `mark` is None for a setting the ledger records no value of, and `kept` says why a
    live run keeps its previous settings. The pod's status reads as unknown here."""
    eff = v.ctx.effective(v.st)
    groups = settings_groups(eff)
    vpn = [setting_row(eff, k) for k in VPN_KEYS]
    marks, kept = _marks(v, eff.eng)
    rows = {g["id"]: [r for card in g["cards"] for r in card["rows"]] for g in groups}
    for row in (*(r for of in rows.values() for r in of), *vpn):
        row["mark"] = marks.get(row["key"])
    subs = _subs(groups)
    scope_in, scope_out = _entries(eff.eng.scope.in_), _entries(eff.eng.scope.out)
    a, pod_status = v.actions(slugs=COMMANDS, pod=False)
    return {"groups": groups, "subs": subs, "differs": [r for gid, of in rows.items() for r in differing(gid, of)],
            "nav": [{"title": "Settings", "items": [{"key": k, "title": t, "count": len(scope_in) if k == "scope" else None}
                                                   for k, t in subs.items() if k not in PAGES]},
                    {"title": "Engagement", "items": [{"key": k, "title": subs[k]} for k in PAGES]}],
            "scope_in": scope_in, "scope_out": scope_out,
            "scope_rules": _rules(v.state.get("scope_rules", []), scope_in, scope_out, CL.closed(v.st.log)),
            "provided": _provided(eff), "problems": list(eff.problems) + list(eff.ignored),
            "control": v.state["control"], "kept": kept,
            "vpn": vpn, "a": a, "pod": pod_status}


def frag_brief(v: TabView, out: dict[str, Any]) -> None:
    out["text"] = viewed(v.st, "brief")


def frag_pod(v: TabView, out: dict[str, Any]) -> None:
    out["job"] = pod_job(v.ctx, v.d)                  # first: the host agent's reachability the pod commands read
    out["a"], out["pod"] = v.actions(slugs=COMMANDS)
    out["gateway_follows"] = GW.follows(v.d, v.ctx.effective(v.st).eng.pod)
    out["up_cmd"] = shlex.join(["magi", "pod", "up", "-d", host_path(v.d)])


FRAGMENTS: dict[str, Fragment] = {"brief": Fragment(frag_brief), "pod": Fragment(frag_pod)}
