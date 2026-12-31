"""The operator command registry: each command does the same from the console, the CLI and the command API, plus the
scope, setting and credential edits and the skill a steer carries."""
import json
import re
from pathlib import Path
from typing import Any

import pytest
from fixtures import commands as FX
from fixtures.audit import audit_lines
from fixtures.commands import (
    _TRACKED,
    STARTS,
    SURFACES,
    SURFACES_OF,
    _apply,
    _cmd,
    _effects,
    _invoke,
    _live,
    _tracks_on,
    operator_ctx,
    run_with,
)
from fixtures.content import own_content
from fixtures.engyaml import doc_of, edit_doc, new_engagement, text_of
from fixtures.frozen import frozen_cfg
from fixtures.heartbeat import live_heartbeat
from fixtures.ledger_seed import REPO, as_worker, last_seq, ret, seed, spawn
from fixtures.perms import mode_of
from fixtures.pod import PODS, FakePods
from fixtures.web import actions as _actions
from fixtures.web import seed_engagement, seeded_client

from magi.commands import REGISTRY
from magi.commands import lifecycle as L
from magi.commands.cards import check_proposal
from magi.commands.console import parse as console_parse
from magi.commands.core import CommandError
from magi.state import EventStore
from magi.state import lifecycle as LC

fakes = FX.fakes  # the shared fixture of fixtures.commands, named here for pytest


def _adds_to_scope(host: str):
    def setup(d: Path) -> None:
        with edit_doc(d) as doc:
            doc["scope"]["in"].append({"kind": "host", "value": host})
    return setup


def _excludes_a_system(d: Path) -> None:
    with edit_doc(d) as doc:
        doc["scope"].setdefault("out", []).append({"kind": "asn", "value": "AS64511"})


def _inventoried(d: Path) -> None:
    """A setup: app.box1.lab added to scope.in by hand and recorded in the inventory, live with a web service."""
    _adds_to_scope("app.box1.lab")(d)
    _apply({"kind": "inventory.upsert", "asset": "app.box1.lab", "cls": "in", "evidence": "a scope.in entry",
            "live": True, "services": ["web"]})(d)


def _listed_lead(d: Path) -> None:
    """A setup: the run only looks, and F-001 is a lead of its list of hosts about app.box1.lab."""
    from magi.engagement import settings as S
    _inventoried(d)
    with EventStore(d) as s:
        S.change_settings(d, s, {"mode": "supervised", "admission": "inventory", "roe.depth": "recon"}, cfg=frozen_cfg(), source="cli")
    _apply({"kind": "lead.add", "actor": "operator", "scope_item": "+hosts", "host": "app.box1.lab",
            "claim": "the export page answers anyone", "saw": "a link to it in the front page"})(d)


def _set_first(d: Path) -> None:
    from magi.engagement import settings as S
    s = EventStore(d)
    S.change_settings(d, s, {"budgets.max_concurrent_handlers": "3"}, cfg=frozen_cfg(), source="cli")
    s.close()


def _other(d: Path) -> None:
    new_engagement(d.parent.parent / "labs" / "other", "other", "lab")      # its console runs the root command


def _accepted_elsewhere(d: Path) -> None:
    """A setup: labs/other holds a finding on 10.0.0.5 that its review accepted."""
    _other(d)
    with EventStore(d.parent.parent / "labs" / "other") as s:
        seed(s, "10.0.0.5")
        s.apply({"kind": "finding.add", "title": "anonymous ftp", "severity": "medium", "scope_item": "10.0.0.5",
                 "draft": "findings/10.0.0.5-ftp.md", "artifact": "evidence/ftp.txt", "root_cause": "anonymous-ftp-write"})
        s.apply({"kind": "finding.review", "id": "F-001", "verdict": "accept"})


# a finding of 10.0.0.5 its review accepted
_ACCEPTED = ({"kind": "finding.add", "title": "anonymous ftp", "severity": "medium", "scope_item": "10.0.0.5",
              "draft": "findings/10.0.0.5-anonymous.md", "artifact": "evidence/ftp.txt", "root_cause": "anonymous-ftp"},
             {"kind": "finding.review", "id": "F-001", "verdict": "accept", "reviewer": "glm"})


def _archived(d: Path) -> str:
    _other(d)
    dst, _note = L.archive(d.parent.parent, "labs", "box1", cfg={}, docker_client=lambda: None)
    return f"labs/{dst.name}"


VPN = b"client\nremote 10.10.10.10 1194\n"


def _vpn_file(d: Path) -> str:
    """A config already in vpn/: the console names it, the CLI reads it from its path, the web uploads its bytes."""
    (d / "vpn").mkdir(exist_ok=True)
    (d / "vpn" / "lab.ovpn").write_bytes(VPN)
    return str(d / "vpn" / "lab.ovpn")


HOSTS = b"asset,owner\nq.example,ops\nr.example,ops\n"


def _gateway_wrote(d: Path) -> None:
    """A setup: the gateway of the pod would have refused one contact."""
    (d / "gateway" / "out").mkdir(parents=True)
    (d / "gateway" / "out" / "contacts.jsonl").write_text(json.dumps(
        {"t": 1.0e9, "dir": "out", "verdict": "would refuse", "reason": "not in scope", "dst": "192.0.2.9", "proto": "tcp", "port": 8443,
         "names": []}) + "\n")


def _host_list(d: Path) -> str:
    f = d.parents[2] / "hosts.csv"
    f.write_bytes(HOSTS)
    return str(f)


def _provided_cred(d: Path) -> None:
    with edit_doc(d) as doc:
        doc["roe"]["provided_credentials"] = [
            {"username": "jdoe", "type": "password", "secret_file": "creds/jdoe.password"}]
    (d / "creds").mkdir(exist_ok=True)
    (d / "creds" / "jdoe.password").write_text("hunter2")


# an idle row, and the operator's stage of it
_IDLE = {"kind": "coverage.seed", "items": ["10.0.0.7"]}
_STAGE = {"kind": "coverage.stage", "scope_item": "10.0.0.7", "how": "replace", "objective": "map the admin panel",
          "stop_condition": "it is mapped"}


def _pictured(d: Path) -> None:
    """A setup: the planner's picture, and the session its turn left."""
    with EventStore(d) as s:
        s.apply({"kind": "picture.set", "text": "the admin API first", "started_at": 1}, actor="planner")
        s.apply({"kind": "planner.turn", "cause": "host", "seen_to": 1, "read_to": 1, "started_at": 1, "answered": True,
                 "session_id": "sess-1", "binding": "opus"})


_GOAL = {"kind": "goal.set", "goal_kind": "result", "text": "the root flag of the box is read"}


def _type_goal(d: Path) -> None:
    """A goal recorded in supervised mode: it waits for the operator's confirmation."""
    with EventStore(d) as s:
        s.apply({"kind": "setting.set", "key": "mode", "value": "supervised"})
        s.apply(_GOAL)


# a declared facet of 10.0.0.5 (FT-1), which its handler said does not apply when `waived`
_SCAN = {"kind": "facet.open", "scope_item": "10.0.0.5", "declared": "lab-methodology/tcp-all",
         "subject": {"per": "row"}, "closes": {"fact": "tcp-scan", "shape": "one-of", "values": ["all", "partial"]},
         "title": "every TCP port", "phase": "recon", "do": "scan every TCP port of the host",
         "skill": "lab-methodology", "digest": "a" * 8}


def _faceted(waived: bool, *then: tuple[dict, str]):
    """10.0.0.5 holds FT-1, waiting for a ruling when `waived`, then each (event, actor) of `then`."""
    def setup(d: Path) -> None:
        with EventStore(d) as s:
            s.apply(_SCAN, actor="coordinator")
            if waived:                              # the seeded session hands back; the next one says it
                ret(s, "10.0.0.5")
                spawn(s, "10.0.0.5", worker_id="worker:w1")
                as_worker(s, {"kind": "facet.waive", "scope_item": "10.0.0.5", "facet": "FT-1", "why": "absent",
                              "reason": "the host filters every TCP port but 80"}, "worker:w1")
            for e, actor in then:
                s.apply(e, actor=actor)
    return setup


_RULED_OUT = {"kind": "facet.rule", "scope_item": "10.0.0.5",
              "rule_out": [{"id": "FT-1", "reason": "the host filters every TCP port"}]}


# slug: (setup, console line, CLI args, web form). A setup may return a value the arguments are built from.
_PAGES = ["taint-triage", "web-injection-xml/xxe"]       # a page of the audit skill and another skill's
_OPEN = f"/open-surface {REPO} xml-parser --refs={','.join(_PAGES)} the import reads a remote document"
CASES = {
    "start": (None, "/start --max-spawns=2", ["start", "--max-spawns", "2"], {"max_spawns": "2"}),
    "stop": (_live, "/stop", ["stop"], {}),
    "cancel": (_live, "/cancel 10.0.0.5 --yes", ["cancel", "10.0.0.5", "--yes"], {"target": "10.0.0.5", "confirm": "1"}),
    "steer": (None, "/steer 10.0.0.5 look at 8080", ["steer", "10.0.0.5", "look at 8080"], {"target": "10.0.0.5", "text": "look at 8080"}),
    "steer!": (_live, "/steer! 10.0.0.5 look at 8080", ["steer!", "10.0.0.5", "look at 8080"],
               {"target": "10.0.0.5", "text": "look at 8080"}),
    "handback": (_live, "/handback 10.0.0.5 wrap up", ["handback", "10.0.0.5", "wrap up"], {"target": "10.0.0.5", "note": "wrap up"}),
    "budget": (_live, "/budget 10.0.0.5 +5", ["budget", "10.0.0.5", "+5"], {"target": "10.0.0.5", "add": "+5"}),
    "retire": (_live, "/retire 10.0.0.5", ["retire", "10.0.0.5"], {"target": "10.0.0.5"}),
    "hold": (None, "/hold 10.0.0.5", ["hold", "10.0.0.5"], {"target": "10.0.0.5"}),
    "reopen": (_apply({"kind": "coverage.set", "scope_item": "10.0.0.5", "state": "deferred"}), "/reopen 10.0.0.5",
               ["reopen", "10.0.0.5"], {"target": "10.0.0.5"}),
    "defer": (None, "/defer 10.0.0.5", ["defer", "10.0.0.5"], {"target": "10.0.0.5"}),
    "close": (_faceted(False, (_RULED_OUT, "operator")), "/close 10.0.0.5 clean the brief bars every TCP check",
              ["close", "10.0.0.5", "clean", "the brief bars every TCP check"],
              {"target": "10.0.0.5", "verdict": "clean", "reason": "the brief bars every TCP check"}),
    "deadend": (_apply({"kind": "deadend.add", "objective": "log in", "failure_signature": "code 2", "target": "10.0.0.5",
                        "deadend_kind": "transient"}), "/deadend DE-1 the pod left over IPv6",
                ["deadend", "DE-1", "the pod left over IPv6"], {"deadend": "DE-1", "reason": "the pod left over IPv6"}),
    "met": (_apply({"kind": "deadend.add", "objective": "forge the cookie", "failure_signature": "the key is not known",
                    "target": "10.0.0.5", "deadend_kind": "structural", "unless": ["the signing key disclosed"],
                    "awaits": [{"kind": "judgement"}], "facet": "forge the cookie", "severity": "high"},
                   {"kind": "map.upsert_host", "host": "10.0.0.5", "facts": ["signing_key=readable in /backup"]}),
            "/met DE-1 1 --fact=signing_key --on=10.0.0.5", ["met", "DE-1", "1", "--fact", "signing_key", "--on", "10.0.0.5"],
            {"deadend": "DE-1", "condition": "1", "fact": "signing_key", "on": "10.0.0.5"}),
    "prioritise": (None, "/prioritise 10.0.0.5", ["prioritise", "10.0.0.5"], {"target": "10.0.0.5"}),
    "prioritise-clear": (_apply({"kind": "coverage.set", "scope_item": "10.0.0.5", "prioritised": True}),
                         "/prioritise-clear 10.0.0.5", ["prioritise-clear", "10.0.0.5"], {"target": "10.0.0.5"}),
    "open-surface": (_tracks_on, _OPEN,
                     ["open-surface", REPO, "xml-parser", "the import reads a remote document", "--refs", ",".join(_PAGES)],
                     {"target": REPO, "slug": "xml-parser", "reason": "the import reads a remote document", "refs": _PAGES}),
    "approve": (None, "/approve", ["approve"], {}),
    "deny": (None, "/deny 10.0.0.5 too noisy", ["deny", "10.0.0.5", "too noisy"], {"target": "10.0.0.5", "note": "too noisy"}),
    "answer": (_apply({"kind": "gate.open", "scope_item": "10.0.0.6", "gate_kind": "operator",
                       "next_step": "which VPN profile reaches the lab?"}),
               "/answer 10.0.0.6 answer the second one", ["answer", "10.0.0.6", "answer", "the second one"],
               {"target": "10.0.0.6", "option": "answer", "note": "the second one"}),
    "scope-rule": (None, "/scope rule allow api.other.example program FAQ", ["scope", "rule", "allow", "api.other.example", "program FAQ"],
                   {"action": "allow", "host": "api.other.example", "note": "program FAQ"}),
    "scope-import": (_host_list, "/scope import hosts.csv --column=asset --out",
                     ["scope", "import", "{}", "--column", "asset", "--out"],
                     {"file": ("hosts.csv", HOSTS), "column": "asset", "out": "1"}),
    "scope-add": (None, "/scope add in 10.0.0.6 --kind=host second box", ["scope", "add", "in", "10.0.0.6", "second box", "--kind", "host"],
                  {"section": "in", "entry": "10.0.0.6", "kind": "host", "note": "second box"}),
    "scope-remove": (_adds_to_scope("10.0.0.6"), "/scope remove in host:10.0.0.6 --yes",
                     ["scope", "remove", "in", "host:10.0.0.6", "--yes"],
                     {"section": "in", "entry": "host:10.0.0.6", "confirm": "1"}),
    "scope-expand": (_excludes_a_system, "/scope expand AS64511 --prefix=198.18.113.0/24 --yes",
                     ["scope", "expand", "AS64511", "--prefix", "198.18.113.0/24", "--yes"],
                     {"asn": "AS64511", "prefix": "198.18.113.0/24", "confirm": "1"}),
    "scope-promote": (_adds_to_scope("app.box1.lab"), "/scope promote app.box1.lab its own app",
                      ["scope", "promote", "app.box1.lab", "its own app"],
                      {"name": "app.box1.lab", "note": "its own app"}),
    "inventory-promote": (_inventoried, "/inventory promote app.box1.lab its own app",
                          ["inventory", "promote", "app.box1.lab", "its own app"],
                          {"asset": "app.box1.lab", "note": "its own app"}),
    "note": (None, "/note the VPN drops every hour", ["note", "the VPN drops every hour"], {"text": "the VPN drops every hour"}),
    "order": (None, "/order work the admin API first", ["order", "work the admin API first"],
              {"text": "work the admin API first"}),
    "order-withdraw": (_apply({"kind": "order.add", "text": "work the admin API first"}), "/order withdraw O-1",
                       ["order-withdraw", "O-1"], {"order": "O-1"}),
    "stage": (_apply(_IDLE), "/stage 10.0.0.7 map the admin panel --stop it is mapped",
              ["stage", "10.0.0.7", "map the admin panel --stop it is mapped"],
              {"target": "10.0.0.7", "text": "map the admin panel --stop it is mapped"}),
    "stage-clear": (_apply(_IDLE, _STAGE), "/stage-clear 10.0.0.7", ["stage-clear", "10.0.0.7"],
                    {"target": "10.0.0.7"}),
    "lead-add": (None, '/lead add 10.0.0.5 --name="default admin password" --site=/admin the admin panel takes the default password',
                 ["lead", "add", "10.0.0.5", "the admin panel takes the default password", "--site", "/admin",
                  "--name", "default admin password"],
                 {"target": "10.0.0.5", "claim": "the admin panel takes the default password", "site": "/admin",
                  "name": "default admin password"}),
    "lead-settle": (_listed_lead, "/lead settle F-001", ["lead", "settle", "F-001"], {"lead": "F-001"}),
    "facet-accept": (_faceted(True), "/facet accept 10.0.0.5", ["facet", "accept", "10.0.0.5"], {"target": "10.0.0.5"}),
    "facet-refuse": (_faceted(True), "/facet refuse 10.0.0.5 FT-1 port 80 answers a full scan",
                     ["facet", "refuse", "10.0.0.5", "FT-1", "port 80 answers a full scan"],
                     {"target": "10.0.0.5", "id": "FT-1", "reason": "port 80 answers a full scan"}),
    "facet-rule-out": (_faceted(False), "/facet rule-out 10.0.0.5 FT-1 --why=barred the brief forbids full scans",
                       ["facet", "rule-out", "10.0.0.5", "FT-1", "the brief forbids full scans", "--why", "barred"],
                       {"target": "10.0.0.5", "id": "FT-1", "reason": "the brief forbids full scans", "why": "barred"}),
    "facet-reopen": (_faceted(False, (_RULED_OUT, "operator")), "/facet reopen 10.0.0.5 FT-1 the filter was lifted",
                     ["facet", "reopen", "10.0.0.5", "FT-1", "the filter was lifted"],
                     {"target": "10.0.0.5", "id": "FT-1", "reason": "the filter was lifted"}),
    "facet-reopen-ruled": (_faceted(False, (_RULED_OUT, "planner")), "/facet reopen-ruled 10.0.0.5",
                           ["facet", "reopen-ruled", "10.0.0.5"], {"target": "10.0.0.5"}),
    "facet-rank-clear": (_faceted(False, ({"kind": "facet.rank", "ids": ["FT-1"], "reason": "the scan first"},
                                          "planner")), "/facet rank-clear", ["facet", "rank-clear"], {}),
    "picture-reset": (_pictured, "/picture reset", ["picture-reset"], {}),
    "picture-render": (_pictured, "/picture render", ["picture-render"], {}),
    "goal-add": (None, "/goal add --kind=result the root flag of the box is read",
                 ["goal", "add", "the root flag of the box is read", "--kind", "result"],
                 {"text": "the root flag of the box is read", "kind": "result"}),
    "goal-edit": (_apply(_GOAL), "/goal edit G-1 the user flag of the box is read",
                  ["goal", "edit", "G-1", "the user flag of the box is read"],
                  {"id": "G-1", "text": "the user flag of the box is read"}),
    "goal-withdraw": (_apply(_GOAL), "/goal withdraw --yes G-1 the brief changed",
                      ["goal", "withdraw", "G-1", "the brief changed", "--yes"],
                      {"id": "G-1", "reason": "the brief changed", "confirm": "1"}),
    "goal-reopen": (_apply(_GOAL, {"kind": "goal.met", "id": "G-1", "note": "seen"}), "/goal reopen G-1 the flag was stale",
                    ["goal", "reopen", "G-1", "the flag was stale"], {"id": "G-1", "reason": "the flag was stale"}),
    "goal-met": (_apply(_GOAL), "/goal met --yes G-1 the flag is in evidence",
                 ["goal", "met", "G-1", "the flag is in evidence", "--yes"],
                 {"id": "G-1", "note": "the flag is in evidence", "confirm": "1"}),
    "goal-confirm": (_type_goal, "/goal confirm", ["goal", "confirm"], {}),
    "finish": (None, "/finish --yes the client ended the test window", ["finish", "the client ended the test window", "--yes"],
               {"note": "the client ended the test window", "confirm": "1"}),
    "finish-withdraw": (_apply({"kind": "finish", "note": "the window ended"}), "/finish-withdraw the window was extended",
                        ["finish-withdraw", "the window was extended"], {"reason": "the window was extended"}),
    "cleanup-waive": (None, "/cleanup waive --id=c1 --yes the lab is reset when stopped",
                      ["cleanup", "waive", "the lab is reset when stopped", "--id", "c1", "--yes"],
                      {"id": "c1", "note": "the lab is reset when stopped", "confirm": "1"}),
    "finding-rate": (_apply(*_ACCEPTED), "/finding rate F-001 high the share holds the backups",
                     ["finding", "rate", "F-001", "high", "the share holds the backups"],
                     {"finding": "F-001", "severity": "high", "reason": "the share holds the backups"}),
    "finding-send-back": (_apply(*_ACCEPTED), "/finding send-back F-001 name the files it holds",
                          ["finding", "send-back", "F-001", "name the files it holds"],
                          {"finding": "F-001", "reason": "name the files it holds"}),
    "findings-import": (_accepted_elsewhere, "/findings import labs/other --yes", ["findings", "import", "labs/other", "--yes"],
                        {"engagement": "labs/other", "confirm": "1"}),
    "report-render": (None, "/report render --min-severity=high --audience=internal",
                      ["report", "render", "--min-severity", "high", "--audience", "internal"],
                      {"min_severity": "high", "audience": "internal"}),
    "set": (None, "/set budgets.max_concurrent_handlers 4", ["set", "budgets.max_concurrent_handlers", "4"],
            {"key": "budgets.max_concurrent_handlers", "value": "4"}),
    "reset": (_set_first, "/reset budgets.max_concurrent_handlers", ["reset", "budgets.max_concurrent_handlers"],
              {"key": "budgets.max_concurrent_handlers"}),
    "cred-add": (None, "/cred add token api-admin:s3cr:et", ["cred", "add", "token api-admin:s3cr:et"],
                 {"creds": "token api-admin:s3cr:et"}),
    "cred-remove": (_provided_cred, "/cred remove jdoe --yes", ["cred", "remove", "jdoe", "--yes"], {"label": "jdoe", "confirm": "1"}),
    "pod-up": (None, "/pod up", ["pod", "up"], {}),
    "pod-vpn": (_vpn_file, "/pod vpn lab.ovpn", ["pod", "vpn", "{}"], {"config": ("lab.ovpn", VPN)}),
    "gateway-report": (_gateway_wrote, "/gateway report --since=2001-01-01", ["gateway", "report", "--since", "2001-01-01"],
                       {"since": "2001-01-01"}),
    "pod-down": (None, "/pod down", ["pod", "down"], {}),
    "pod-down!": (_live, "/pod down! the lab resets at noon", ["pod", "down!", "the lab resets at noon"],
                  {"reason": "the lab resets at noon"}),
    "pod-remove": (None, "/pod remove --yes", ["pod", "remove", "--yes"], {"confirm": "1"}),
    "pod-remove!": (_live, "/pod remove! --yes the lab resets at noon", ["pod", "remove!", "the lab resets at noon", "--yes"],
                    {"reason": "the lab resets at noon", "confirm": "1"}),
    "archive": (None, "/archive --purge-evidence --confirm=box1", ["archive", "--purge-evidence", "--confirm", "box1"],
                {"purge_evidence": "1", "confirm": "box1"}),
    "delete": (None, "/delete --no-remove-pod --confirm=box1", ["delete", "--no-remove-pod", "--confirm", "box1"],
               {"remove_pod": "0", "confirm": "box1"}),
    "restore": (_archived, "/restore {}", ["restore", "{}"], {"name": "{}"}),
    "delete-archived": (_archived, "/delete-archived {} --confirm=box1", ["delete-archived", "{}", "--confirm", "box1"],
                        {"name": "{}", "confirm": "box1"}),
    "new": (_other, "/new box2 --work=flag-hunt --owner=lab --scope=host:10.0.0.9 --scope=10.0.1.0/24 --network=host",
            ["new", "box2", "--work", "flag-hunt", "--owner", "lab", "--scope", "host 10.0.0.9", "--scope", "10.0.1.0/24", "--network", "host"],
            {"work": "flag-hunt", "owner": "lab", "slug": "box2", "scope": "host 10.0.0.9\n10.0.1.0/24", "network": "host"}),
}
# further argument shapes of a command: case id → (slug, setup, console line, CLI args, web form)
VARIANTS = {
    "start-no-handler": ("start", None, "/start --max-spawns=0", ["start", "--max-spawns", "0"], {"max_spawns": 0}),
    "scope-rule-remove": ("scope-rule", _apply({"kind": "scope.rule", "host": "api.other.example", "action": "allow"}),
                          "/scope rule remove api.other.example", ["scope", "rule", "remove", "api.other.example"],
                          {"action": "remove", "host": "api.other.example"}),
    "set-pairs": ("set", _set_first, "/set roe.allowed=web, api budgets.target_budget=5 --reset=budgets.max_concurrent_handlers",
                  ["set", "roe.allowed=web, api", "budgets.target_budget=5", "--reset", "budgets.max_concurrent_handlers"],
                  {"key": "roe.allowed=web, api", "value": "budgets.target_budget=5", "reset": "budgets.max_concurrent_handlers"}),
    "archive-plain": ("archive", None, "/archive --yes", ["archive", "--yes"], {"confirm": "1"}),
    "approve-step": ("approve", _apply({"kind": "gate.open", "scope_item": "10.0.0.5", "gate_kind": "noise", "next_step": "louder"}),
                     "/approve 10.0.0.5 --step=louder too noisy", ["approve", "10.0.0.5", "too noisy", "--step", "louder"],
                     {"target": "10.0.0.5", "step": "louder", "note": "too noisy"}),
    "steer-interrupt": ("steer", _live, "/steer --interrupt 10.0.0.5 look at 8080",
                        ["steer", "10.0.0.5", "look at 8080", "--interrupt"],
                        {"target": "10.0.0.5", "text": "look at 8080", "interrupt": "1"}),
    "steer-surfaces": ("steer", _apply(*_TRACKED), f"/steer {REPO} read the parser", ["steer", REPO, "read the parser"],
                       {"target": REPO, "text": "read the parser"}),
    "reopen-surfaces": ("reopen", _apply(*_TRACKED, *({"kind": "coverage.close", "scope_item": f"{REPO}#{t}",
                                                       "verdict": "clean"} for t in SURFACES_OF)),
                        f"/reopen {REPO}", ["reopen", REPO], {"target": REPO}),
    "hold-surfaces": ("hold", _apply(*_TRACKED), f"/hold {REPO}", ["hold", REPO], {"target": REPO}),
    "new-default-mode": ("new", _other, "/new box2 --work=pentest --owner=own",
                         ["new", "box2", "--work", "pentest", "--owner", "own"],
                         {"slug": "box2", "work": "pentest", "owner": "own"}),
    "new-platform": ("new", _other, "/new prog --work=bug-bounty --owner=program --platform=hackerone --scope=host:10.0.0.9",
                     ["new", "prog", "--work", "bug-bounty", "--owner", "program", "--platform", "hackerone", "--scope", "host 10.0.0.9"],
                     {"work": "bug-bounty", "owner": "program", "slug": "prog", "platform": "hackerone", "scope": "host 10.0.0.9"}),
}
PARITY = {**{slug: (slug, *case) for slug, case in CASES.items()}, **VARIANTS}
# the commands that ask the Internet from where they run: the host's CLI runs them, the web's API and console refuse
HOST_CLI = {"scope-expand"}
# the commands whose file no engagement directory keeps: the CLI reads it, the web uploads it, the console names none
UPLOADED = {"scope-import"}


# `/steer!` and `/steer --interrupt` record one request, typed `/steer! <row>` and bound to the row's session;
# with no run live the command admits it itself, so its steer and receipt follow
_ASKED = {"kind": "steer", "scope_item": "10.0.0.5", "text": "look at 8080", "interrupt": True}
_APPLIED = {"kind": "receipt", "actor": "coordinator", "of": "request", "outcome": "applied"}
_STEER = [{"kind": "request", "actor": "operator", "events": [_ASKED], "word": "/steer! 10.0.0.5"},
          {**_ASKED, "actor": "operator"}, _APPLIED]
LIVE_STEER = '{"cmd": "recorded"}\n'
_OPENED = {"kind": "coverage.tracks", "scope_item": REPO, "tracks": ["xml-parser"],
           "added": {"xml-parser": "the import reads a remote document"}, "refs": {"xml-parser": _PAGES}}


# what a case records in the ledger, beyond being the same on every surface: each event by the fields it is asked for
RECORDS = {"note": [{"kind": "journal", "actor": "operator", "category": "operator",
                     "text": "the VPN drops every hour"}],
           "cleanup-waive": [{"kind": "cleanup.waive", "actor": "operator", "ids": ["c1"],
                              "note": "the lab is reset when stopped"}],
           "findings-import": [{"kind": "finding.lead", "actor": "operator", "id": "F-001", "title": "anonymous ftp",
                                "severity": "medium", "scope_item": "10.0.0.5", "affected": "10.0.0.5",
                                "root_cause": "anonymous-ftp-write",
                                "lead_from": "labs/other F-001"}],
           "order": [{"kind": "order.add", "actor": "operator", "id": "O-1", "text": "work the admin API first",
                      "by": "operator"}],
           "order-withdraw": [{"kind": "order.withdraw", "actor": "operator", "id": "O-1"}],
           "facet-reopen-ruled": [{"kind": "facet.rule", "actor": "operator", "scope_item": "10.0.0.5", "accept": [],
                                   "refuse": [], "rule_out": [], "by": "operator",
                                   "reopen": [{"id": "FT-1"}]}],
           "facet-rank-clear": [{"kind": "facet.rank", "actor": "operator", "ids": [], "reason": ""}],
           "picture-reset": [{"kind": "picture.reset", "actor": "operator"}],
           "stage-clear": [{"kind": "coverage.stage", "actor": "operator", "scope_item": "10.0.0.7", "how": "clear"}],
           "steer!": _STEER, "steer-interrupt": _STEER,
           # a control act is a request, which the command admits itself with no run live: its event and its receipt
           "open-surface": [{"kind": "request", "actor": "operator", "events": [_OPENED],
                             "word": f"/open-surface {REPO} xml-parser"},
                            {**_OPENED, "actor": "operator"}, _APPLIED]}


def test_a_planners_surface_that_names_another_skills_page_makes_a_card(tmp_path, fakes):
    _root, d = seed_engagement(tmp_path, env=fakes)
    _tracks_on(d)
    with EventStore(d) as s:
        card = check_proposal(operator_ctx(d, s), _OPEN)
    assert REGISTRY[card["slug"]].parse(card["args"]).model_dump()["refs"] == _PAGES


def test_every_registry_command_has_a_parity_case():
    """Host commands are run by test_commands_host; `gateway keep` never returns, and test_gateway_rules steps it."""
    assert set(CASES) | {"gateway-keep"} == {slug for slug, cmd in REGISTRY.items() if not cmd.host}


def _holds(got: Any, want: Any) -> bool:
    """Whether `got` is `want`, but for the fields of a mapping that `want` leaves out."""
    if isinstance(want, dict):
        return all(k in got and _holds(got[k], v) for k, v in want.items())
    if isinstance(want, list):
        return len(got) == len(want) and all(map(_holds, got, want))
    return got == want


def _norm(msg: str) -> str:
    """Drops what is no part of the semantics: archive stamps and the front end a settings delta line names."""
    return re.sub(r"; (console|cli|web)\)", "; SRC)", re.sub(r"@\d{8}T\d{6}Z", "@STAMP", msg))


@pytest.mark.parametrize("case", sorted(PARITY))
def test_each_command_has_the_same_semantics_from_console_cli_and_api(tmp_path, fakes, case):
    slug, setup, line, args, form = PARITY[case]
    FakePods.status_of = ("running" if slug in ("pod-down", "pod-down!", "pod-remove", "pod-remove!", "start")
                          else "absent")      # a setup may change it
    outcomes = {}
    for surface in SURFACES:
        root, d = seed_engagement(tmp_path / surface, env=fakes)
        fakes.delenv("MAGI_ENGAGEMENT_DIR", raising=False)
        got = (setup(d) if setup else None) or ""
        ln, argv = line.format(got), [a.format(got) for a in args]
        data = {k: v.format(got) if isinstance(v, str) else v for k, v in form.items()}
        after = last_seq(d) if d.exists() else 0
        STARTS.clear()
        PODS.clear()
        ok, msg = _invoke(surface, root, d, slug, ln, argv, data)
        if slug in HOST_CLI and surface != "cli":
            assert not ok and "unavailable" in msg, (surface, msg)
            assert _effects(root, d, after)["events"] == [], surface
            continue
        if slug in UPLOADED and surface == "console":
            assert not ok, msg
            assert _effects(root, d, after)["events"] == []
            continue
        assert ok, (surface, msg)
        trail = audit_lines(root, f"cmd.{slug}")
        assert any(a["outcome"] == "ok" for a in trail), (surface, audit_lines(root))
        outcomes[surface] = (_norm(msg), _effects(root, d, after))
    if slug in HOST_CLI:
        assert set(outcomes) == {"cli"}, outcomes
        return
    assert set(outcomes) == set(SURFACES) - ({"console"} if slug in UPLOADED else set())
    assert all(o == outcomes["cli"] for o in outcomes.values()), outcomes
    if case in RECORDS:
        assert _holds(outcomes["api"][1]["events"], RECORDS[case]), outcomes
    if case in ("steer!", "steer-interrupt"):
        assert outcomes["api"][1]["cmd"] == LIVE_STEER, outcomes
    if slug == "start":
        assert [x["max_spawns"] for x in outcomes["api"][1]["starts"]] == [int(form["max_spawns"])], outcomes


def test_scope_add_and_remove_edit_engagement_yaml_and_record_scope_events(tmp_path, fakes):
    c, _root, d = seeded_client(tmp_path, browser=True)
    assert _cmd(c, "scope-add", section="in", entry="host:10.0.0.6", note="second box")["ok"]
    assert _cmd(c, "scope-add", section="out", entry="*.cdn.example")["ok"]                     # kind inferred: domain
    r = _cmd(c, "scope-add", section="in", entry="app.other.example")                           # a bare dotted name: that host
    assert r["ok"] and "app.other.example" in r["message"]
    doc = doc_of(d)
    assert {"kind": "host", "value": "10.0.0.6", "note": "second box"} in doc["scope"]["in"]
    assert {"kind": "host", "value": "app.other.example"} in doc["scope"]["in"]
    assert doc["scope"]["out"] == [{"kind": "domain", "value": "*.cdn.example"}]
    r = _cmd(c, "scope-add", section="out", entry="host:10.0.0.6")
    assert r["status"] == 409 and "scope.in" in r["error"]  # held by the other section
    assert _cmd(c, "scope-add", section="out", entry="new.example", first="1")["status"] == 400      # no exclusion is first
    # not a lab scope kind
    assert _cmd(c, "scope-add", section="in", entry="repo:git.example/x@abc")["status"] == 400
    # scope.in removal is deliberate
    assert _cmd(c, "scope-remove", section="in", entry="10.0.0.6")["status"] == 428
    assert _cmd(c, "scope-remove", section="in", entry="10.0.0.6", confirm="yes")["ok"]          # a bare value names it
    assert _cmd(c, "scope-remove", section="in", entry="app.other.example", confirm="yes")["ok"]
    assert _cmd(c, "scope-remove", section="out", entry="domain:*.cdn.example")["ok"]
    r = _cmd(c, "scope-remove", section="out", entry="nope.example")
    assert r["status"] == 404 and "nope.example" in r["error"]
    doc = doc_of(d)
    assert doc["scope"]["in"] == [{"kind": "host", "value": "10.0.0.5"}] and doc["scope"]["out"] == []
    s = EventStore(d)
    ops = [(e["kind"], e["section"], e["value"]) for e in s.log.events() if e["kind"] in ("scope.add", "scope.remove")
           and e["source"] == "operator"]
    assert ops == [("scope.add", "in", "10.0.0.6"), ("scope.add", "out", "*.cdn.example"), ("scope.add", "in", "app.other.example"),
                   ("scope.remove", "in", "10.0.0.6"), ("scope.remove", "in", "app.other.example"),
                   ("scope.remove", "out", "*.cdn.example")]
    assert {r["id"] for r in s.state["scope"]} == {"host:10.0.0.5"} and s.verify()


def test_scope_add_first_marks_a_new_entry_and_a_listed_one_and_no_entry_that_is_no_target(tmp_path, fakes):
    c, _root, d = seeded_client(tmp_path, browser=True)
    assert _cmd(c, "scope-add", section="in", entry="host:pay.example", first="1")["ok"]
    assert _cmd(c, "scope-add", section="in", entry="10.0.0.5", first="1")["ok"]                 # listed already
    r = _cmd(c, "scope-add", section="in", entry="10.0.0.5", first="1")
    assert r["status"] == 409 and "already in scope.in" in r["error"]
    r = _cmd(c, "scope-add", section="in", entry="corp.lab", kind="ad_domain", first="1")
    assert r["status"] == 400 and "no target" in r["error"]
    assert doc_of(d)["scope"]["in"] == [{"kind": "host", "value": "10.0.0.5", "first": True},
                                        {"kind": "host", "value": "pay.example", "first": True}]
    s = EventStore(d)
    assert {r["value"] for r in s.state["scope"] if r.get("first")} == {"10.0.0.5", "pay.example"} and s.verify()


def test_an_ad_domain_declared_as_a_web_domain_is_corrected_with_scope_remove_scope_add_and_defer(tmp_path, fakes):
    """The correction the operating guide gives. While both entries are listed, the bare name asks which
    kind is meant."""
    c, _root, d = seeded_client(tmp_path, browser=True)
    assert _cmd(c, "scope-add", section="in", entry="domain:corp.lab")["ok"]
    seed(d, "corp.lab")
    r = _cmd(c, "scope-add", section="in", entry="ad_domain:CORP.LAB")
    assert r["ok"] and "corp.lab is no target" in r["message"]
    r = _cmd(c, "scope-remove", section="in", entry="corp.lab", confirm="yes")
    assert r["status"] == 400 and "ad_domain:corp.lab, domain:corp.lab" in r["error"]
    assert _cmd(c, "scope-remove", section="in", entry="ad_domain:corp.lab", confirm="yes")["ok"]

    assert _cmd(c, "scope-remove", section="in", entry="domain:corp.lab", confirm="yes")["ok"]
    assert _cmd(c, "scope-add", section="in", entry="corp.lab", kind="ad_domain")["ok"]
    assert _cmd(c, "defer", target="corp.lab")["ok"]
    assert doc_of(d)["scope"]["in"] == [{"kind": "host", "value": "10.0.0.5"}, {"kind": "ad_domain", "value": "corp.lab"}]
    st = EventStore(d).state
    assert LC.state(next(x for x in st["coverage"] if x["scope_item"] == "corp.lab")) == LC.DEFERRED
    r = _cmd(c, "scope-add", section="in", entry="ad_domain:10.0.0.0")
    assert r["status"] == 400 and "expected the domain's DNS name" in r["error"]


@pytest.mark.parametrize("entry", ["https://app.example/", "url:https://app.example/", "https://app.example/#login"])
def test_scope_remove_takes_an_entry_by_the_value_the_console_shows_however_the_file_writes_it(tmp_path, fakes, entry):
    """The file writes one address under two fragments, which the ledger and the Settings page hold as one entry."""
    c, _root, d = seeded_client(tmp_path, browser=True)
    with edit_doc(d) as doc:
        doc["scope"]["out"] = [{"kind": "url", "value": f"https://app.example/#{x}"} for x in ("login", "/admin")]
    assert _cmd(c, "scope-add", section="out", entry="nope.example")["ok"]           # any edit records the hand edit
    r = _cmd(c, "scope-remove", section="out", entry=entry)
    assert r["ok"], r
    assert doc_of(d)["scope"]["out"] == [{"kind": "host", "value": "nope.example"}]
    with EventStore(d) as s:
        assert {x["id"] for x in s.state["scope"]} == {"host:10.0.0.5", "host:nope.example"}


def test_scope_rule_remove_withdraws_the_rule_and_names_every_entry_that_still_covers_the_destination(tmp_path, fakes):
    """A `domain` entry covers a bare name's host too: the reply names it, with the host entry and their section."""
    c, _root, d = seeded_client(tmp_path, browser=True)
    assert _cmd(c, "scope-rule", action="allow", host="API.other.example", note="faq")["ok"]
    r = _cmd(c, "scope-rule", action="remove", host="api.other.example")
    assert r["ok"] and "host:api.other.example" in r["message"]
    r = _cmd(c, "scope-rule", action="remove", host="api.other.example")
    assert not r["ok"] and "api.other.example" in r["error"]
    s = EventStore(d)
    assert "scope_rules" not in s.state and s.verify()
    assert _cmd(c, "scope-rule", action="allow", host="api.other.example")["ok"]
    assert _cmd(c, "scope-add", section="in", entry="domain api.other.example")["ok"]            # a domain entry of the same name
    r = _cmd(c, "scope-rule", action="remove", host="api.other.example")
    names = ("host:api.other.example", "domain:api.other.example", "scope.in")
    assert r["ok"] and all(t in r["message"] for t in names)
    assert "scope.out" not in r["message"]
    assert _cmd(c, "scope-rule", action="deny", host="cdn.other.example")["ok"]
    r = _cmd(c, "scope-rule", action="remove", host="cdn.other.example")
    assert r["ok"] and "host:cdn.other.example" in r["message"] and "scope.out" in r["message"]
    assert "scope.in" not in r["message"]
    assert EventStore(d).state.get("scope_rules") is None and EventStore(d).verify()           # a reopened ledger agrees


def test_set_with_pairs_is_one_write_with_one_setting_event_per_changed_key(tmp_path, fakes):
    c, _root, d = seeded_client(tmp_path, browser=True)
    assert _cmd(c, "set", key="budgets.max_concurrent_handlers", value="3")["ok"]
    before = last_seq(d)
    r = _cmd(c, "set", key="roles.handler.binding=opus", value="roles.handler.fallback=glm, sonnet budgets.target_budget=5",
             reset="budgets.max_concurrent_handlers")
    assert r["ok"], r
    doc = doc_of(d)
    assert doc["roles"] == {"handler": {"binding": "opus", "fallback": ["glm", "sonnet"]}}
    assert doc["budgets"] == {"target_budget": 5}
    s = EventStore(d)
    keys = [e["key"] for e in s.log.events(before) if e["kind"] == "setting.set"]
    assert sorted(keys) == ["budgets.max_concurrent_handlers", "budgets.target_budget", "roles.handler.binding",
                            "roles.handler.fallback"]
    s.close()
    seq = last_seq(d)
    # unchanged: nothing recorded
    assert _cmd(c, "set", key="budgets.target_budget=5")["ok"] and last_seq(d) == seq
    r = _cmd(c, "set", key="budgets.target_budget=7", value="roles.handler.binding=ghost")      # all or none
    assert r["status"] == 409 and "roles.handler.binding" in r["error"]
    assert doc_of(d)["budgets"] == {"target_budget": 5}
    # a pair naming mode needs a confirmation
    assert _cmd(c, "set", key="budgets.target_budget=6", value="mode=supervised")["status"] == 428
    r = _cmd(c, "set", key="budgets.target_budget=6", reset="budgets.target_budget")
    assert r["status"] == 400 and "budgets.target_budget" in r["error"]
    assert not _cmd(c, "set", key="nope=1")["ok"] and not _cmd(c, "set", key="mode")["ok"]


def test_cred_remove_drops_the_entry_and_its_secret_file_only(tmp_path, fakes):
    c, _root, d = seeded_client(tmp_path, browser=True)
    _provided_cred(d)
    with edit_doc(d) as doc:
        doc["roe"]["provided_credentials"] += [
            {"name": "jdoe", "type": "token", "secret_file": "creds/jdoe.token"},
            {"username": "ops", "type": "password", "secret_file": "creds/ops.password"}]
    (d / "creds" / "jdoe.token").write_text("t0k")
    (d / "creds" / "ops.password").write_text("pw")
    acts = _actions(c)
    assert acts["cred-remove"]["choices"] == {"label": ["jdoe", "ops"]} and acts["cred-remove"]["confirm"] == "confirm"
    r = _cmd(c, "cred-remove", label="jdoe", confirm="yes")
    assert r["status"] == 400 and "--type" in r["error"]  # two credentials named jdoe: the type picks one
    assert _cmd(c, "cred-remove", label="jdoe", type="token", confirm="yes")["ok"]
    creds = doc_of(d)["roe"]["provided_credentials"]
    assert [(x.get("username") or x.get("name"), x["type"]) for x in creds] == [("jdoe", "password"), ("ops", "password")]
    assert sorted(p.name for p in (d / "creds").iterdir()) == ["jdoe.password", "ops.password"]
    assert _cmd(c, "cred-remove", label="ghost", confirm="yes")["status"] == 404


def test_cred_add_keeps_the_secret_in_a_private_file_and_out_of_every_audit_line(tmp_path, fakes):
    """On every surface; engagement.yaml does not hold the secret either."""
    for surface in SURFACES:
        root, d = seed_engagement(tmp_path / surface, env=fakes)
        ok, msg = _invoke(surface, root, d, "cred-add", "/cred add jdoe:hunter2", ["cred", "add", "jdoe:hunter2"],
                          {"creds": "jdoe:hunter2"})
        assert ok and "jdoe" in msg, (surface, msg)
        secret = d / "creds" / "jdoe.password"
        assert secret.read_text() == "hunter2" and mode_of(secret) == 0o600
        assert mode_of(d / "creds") == 0o700 and "hunter2" not in text_of(d)
        audit = json.dumps(audit_lines(root))
        assert "hunter2" not in audit and '"cmd.cred-add"' in audit, (surface, audit)
        refused = _invoke(surface, root, d, "cred-add", "/cred add hunter2", ["cred", "add", "hunter2"], {"creds": "hunter2"})
        assert not refused[0] and "hunter2" not in json.dumps(audit_lines(root)), (surface, refused)
    with pytest.raises(CommandError, match="options before") as e:               # an option behind the secret is no part of it
        console_parse("/cred add jdoe:hunter2 --role=buyer")
    assert "hunter2" not in str(e.value)
    assert console_parse("/cred add --role=buyer jdoe:hunter2 --x")[1] == {"role": "buyer", "creds": "jdoe:hunter2 --x"}
    assert REGISTRY["cred-add"].usage().endswith("label:secret]")


def _close(d: Path, verdict: str) -> tuple[str, str]:
    """`/close 10.0.0.5 <verdict>` typed with no run live: what it answers, and the row's state."""
    with EventStore(d) as s:
        said = run_with(REGISTRY["close"], operator_ctx(d, s), target="10.0.0.5", verdict=verdict, reason="barred")
        return said, s.state["coverage"][0]["state"]


def test_the_operators_close_is_refused_by_its_write_while_a_session_of_the_row_is_in_course(tmp_path, fakes):
    """The close is recorded and its write refuses it; once the session has handed back, the same close applies."""
    _, d = seed_engagement(tmp_path, env=fakes)
    _faceted(False, (_RULED_OUT, "operator"))(d)
    said, state = _close(d, "clean")
    assert ": refused: a session of 10.0.0.5 " in said and state != "covered", said
    with EventStore(d) as s:
        ret(s, "10.0.0.5")
    said, state = _close(d, "clean")
    assert said.endswith(": applied") and state == "covered", said


def test_the_operators_close_takes_its_verdict_as_the_write_finds_the_rows_findings(tmp_path, fakes):
    """`finding` needs an accepted finding linked to the row, and with one linked every other verdict is refused."""
    _, d = seed_engagement(tmp_path, env=fakes)
    _faceted(False, (_RULED_OUT, "operator"))(d)
    with EventStore(d) as s:
        ret(s, "10.0.0.5")
    said, state = _close(d, "finding")
    assert ": refused: 10.0.0.5: no accepted finding " in said and state != "covered", said
    with EventStore(d) as s:
        s.apply({"kind": "finding.review", "id": "F1", "verdict": "accept"})
    said, state = _close(d, "clean")
    assert ": refused: 10.0.0.5: an accepted finding " in said and state != "covered", said
    said, state = _close(d, "finding")
    assert said.endswith(": applied") and state == "covered", said


# ---------------------------------------------------------------- /steer with attached skill material
@pytest.fixture
def skill_tree(tmp_path, monkeypatch):
    """A content tree with the skill `probing` and its reference `cheatsheet`; type profiles, rules and roles are the
    shipped ones, so scaffolding never depends on a profile an earlier test cached."""
    ref = tmp_path / "content" / "skills" / "probing" / "references"
    ref.mkdir(parents=True)
    (ref.parent / "SKILL.md").write_text("---\nname: probing\ndescription: Probe a service.\n---\nbody\n")
    (ref / "cheatsheet.md").write_text("notes\n")
    own_content(monkeypatch, tmp_path / "content")


def _steers(d: Path) -> list[dict]:
    with EventStore(d) as s:
        return [{k: e.get(k) for k in ("scope_item", "text", "skill", "refs")} for e in s.log.events(kinds=("steer",))]


def _commands(d: Path) -> list[dict]:
    """The live commands recorded in `d`'s ledger, oldest first."""
    with EventStore(d) as s:
        return list(s.log.events(kinds=("request",)))


def test_a_steer_records_its_skill_selection_and_a_bad_one_writes_no_steer(tmp_path, fakes, skill_tree):
    c, _root, d = seeded_client(tmp_path, browser=True)
    assert _cmd(c, "steer", target="10.0.0.5", text="read it", skill="probing")["ok"]
    assert _cmd(c, "steer", target="10.0.0.5", text="and this", skill="probing", refs=["cheatsheet"])["ok"]
    assert _cmd(c, "steer", target="10.0.0.5", text="plain")["ok"]
    got = _steers(d)
    assert got[0]["skill"] == "probing" and not got[0]["refs"]
    assert got[1]["skill"] == "probing" and got[1]["refs"] == ["cheatsheet"]
    assert got[2]["skill"] is None and not got[2]["refs"]
    before = len(got)
    for bad in ({"skill": "no-such-skill"}, {"skill": "probing", "refs": ["nope"]}, {"refs": ["cheatsheet"]}):
        r = _cmd(c, "steer", target="10.0.0.5", text="x", **bad)
        assert not r["ok"] and r["status"] == 400, (bad, r)
    assert len(_steers(d)) == before


def test_a_steer_on_a_repository_with_surfaces_gives_every_surface_the_same_selection(tmp_path, fakes, skill_tree):
    c, _root, d = seeded_client(tmp_path, browser=True)
    _apply(*_TRACKED)(d)
    assert _cmd(c, "steer", target=REPO, text="look", skill="probing", refs=["cheatsheet"])["ok"]
    got = _steers(d)
    assert [x["scope_item"] for x in got] == [f"{REPO}#{t}" for t in SURFACES_OF]
    assert all(x["skill"] == "probing" and x["refs"] == ["cheatsheet"] for x in got)


@pytest.mark.parametrize("slug,extra", [("steer!", {}), ("steer", {"interrupt": True})])
def test_an_interrupting_steer_carries_its_selection_in_the_request_and_the_steer_it_asks_for(tmp_path, fakes, skill_tree, slug, extra):
    c, _root, d = seeded_client(tmp_path, browser=True)
    _live(d)
    assert _cmd(c, slug, target="10.0.0.5", text="look", skill="probing", refs=["cheatsheet"], **extra)["ok"]
    sent = {"scope_item": "10.0.0.5", "text": "look", "skill": "probing", "refs": ["cheatsheet"]}
    assert _steers(d) == [sent]                   # no run is live: the command admits its request itself
    assert [(e["word"], e["events"]) for e in _commands(d)] == [
        ("/steer! 10.0.0.5", [{"kind": "steer", **sent, "interrupt": True}])]
    r = _cmd(c, slug, target="10.0.0.5", text="again", skill="no-such-skill", **extra)
    assert not r["ok"] and _steers(d) == [sent] and len(_commands(d)) == 1


def test_a_steer_that_interrupts_names_a_row_so_a_worker_that_is_no_row_is_refused_whatever_it_carries(tmp_path, fakes, skill_tree):
    """`/steer!` asks for a steer bound to a row's handler session, so a scout's key is refused and a
    handler's names its row."""
    c, _root, d = seeded_client(tmp_path, browser=True)
    live_heartbeat(d, "running", running=("10.0.0.5",), workers=("scout:10.0.0.5",))
    for extra in ({"skill": "probing"}, {}):
        r = _cmd(c, "steer!", target="scout:10.0.0.5", text="look", **extra)
        assert not r["ok"] and "is not a scope item" in r["error"] and _steers(d) == []
    assert not (d / "coordinator.cmd").exists() or not (d / "coordinator.cmd").read_text()
    _live(d)                                    # the handler's session runs: in the ledger and in the run's heartbeat
    assert _cmd(c, "steer!", target="handler:10.0.0.5", text="look", skill="probing")["ok"]


@pytest.mark.parametrize("slug,extra", [("steer", {}), ("steer", {"interrupt": True}), ("steer!", {})])
def test_a_steer_of_a_finished_row_is_refused_unless_a_session_still_works_it(tmp_path, fakes, slug, extra):
    c, _root, d = seeded_client(tmp_path, browser=True)
    row = "10.0.0.6"
    _apply({"kind": "coverage.seed", "items": [row]}, {"kind": "coverage.close", "scope_item": row, "verdict": "clean"})(d)
    for target in (row, f"handler:{row}"):
        r = _cmd(c, slug, target=target, text="look", **extra)
        assert not r["ok"] and f"{target}: it is covered" in r["error"], r
    assert _steers(d) == [] and _commands(d) == []
    live_heartbeat(d, "running", running=(row,))
    assert _cmd(c, "steer", target=row, text="look")["ok"]


@pytest.mark.parametrize("surface", ("console", "cli", "api"))
@pytest.mark.parametrize("where", ("before-text", "before-target"))
def test_every_surface_parses_skill_and_repeated_refs(tmp_path, fakes, skill_tree, surface, where):
    root, d = seed_engagement(tmp_path, env=fakes)
    fakes.delenv("MAGI_ENGAGEMENT_DIR", raising=False)
    sel_line = "--skill=probing --refs=cheatsheet --refs=cheatsheet"
    line = (f"/steer 10.0.0.5 {sel_line} look at 8080" if where == "before-text"
            else f"/steer {sel_line} 10.0.0.5 look at 8080")
    args = ["steer", "10.0.0.5", "look at 8080", "--skill", "probing", "--refs", "cheatsheet", "--refs", "cheatsheet"]
    ok, msg = _invoke(surface, root, d, "steer", line, args,
                      {"target": "10.0.0.5", "text": "look at 8080", "skill": "probing",
                       "refs": ["cheatsheet", "cheatsheet"]})
    assert ok, msg
    assert _steers(d) == [{"scope_item": "10.0.0.5", "text": "look at 8080", "skill": "probing",
                          "refs": ["cheatsheet", "cheatsheet"]}]


def test_the_refs_of_a_steer_are_bounded_before_anything_is_written(tmp_path, fakes, skill_tree):
    from magi.state.models import MEMORY_LIST_MAX
    c, _root, d = seeded_client(tmp_path, browser=True)
    r = _cmd(c, "steer", target="10.0.0.5", text="x", skill="probing", refs=["cheatsheet"] * (MEMORY_LIST_MAX + 1))
    assert not r["ok"] and r["status"] in (400, 422) and _steers(d) == []


def test_a_regular_steer_with_a_skill_on_a_worker_that_is_no_row_is_refused_and_handler_prefix_maps_to_its_row(tmp_path, fakes, skill_tree):
    c, _root, d = seeded_client(tmp_path, browser=True)
    r = _cmd(c, "steer", target="scout:10.0.0.5", text="x", skill="probing")
    assert not r["ok"] and r["status"] == 400 and _steers(d) == []
    assert _cmd(c, "steer", target="handler:10.0.0.5", text="x", skill="probing")["ok"]
    assert [x["scope_item"] for x in _steers(d)] == ["10.0.0.5"]


@pytest.mark.parametrize("slug,extra", [("steer", {}), ("steer", {"interrupt": True}), ("steer!", {})])
def test_a_generated_steer_line_keeps_its_attachment_when_executed_by_the_console(tmp_path, fakes, skill_tree, slug, extra):
    root, d = seed_engagement(tmp_path, env=fakes)
    _live(d)
    cmd = REGISTRY[slug]
    args = cmd.parse({"target": "10.0.0.5", "text": "Use --script here", "skill": "probing",
                      "refs": ["cheatsheet"], **extra})
    ok, msg = _invoke("console", root, d, slug, cmd.line(args), [], {})
    assert ok, msg
    sent = {"scope_item": "10.0.0.5", "text": "Use --script here", "skill": "probing", "refs": ["cheatsheet"]}
    assert _steers(d) == [sent]                  # no run is live: an interrupt's request is admitted by the command
    assert [e["events"] for e in _commands(d)] == ([[{"kind": "steer", **sent, "interrupt": True}]]
                                                   if slug == "steer!" or extra else [])
