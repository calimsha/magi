"""The brief of a handler's stage: what every stage is sent, what its facets select, the sections it leaves out, named
with counts in its first message, and `row_read`, which reads one section of the session's own row and no other."""
from types import SimpleNamespace
from typing import Any, cast

import pytest
from fixtures.coordinator import (
    add_finding,
    handed_back,
    lab,
    reviewer_script,
    row_verdict,
    run_coordinator,
    verdicts,
)
from fixtures.engyaml import engagement_model
from fixtures.frozen import frozen_cfg
from fixtures.ledger_seed import (
    finding_event,
    host_lead,
    lead_rows,
    mk,
    on_a_line,
    product_facet,
    ret,
    seed,
    spawn,
)
from fixtures.profiles import profiles
from fixtures.runtime import bare_runtime, request_of
from fixtures.worker import mcp_over, text_caller, worker_ctx

from magi.engagement.loader import sync_ledger
from magi.exec.inventory import CACHE_NAME
from magi.runtime.request import Resume
from magi.state.views import spawn as SV

SI = "10.0.0.5"


def _first(tmp_path, s, *, facets=(), producer: str | None = "planner", planner: bool = False,
           resumed: str | None = None, pair: str = "lab", row: str = SI, kind: str = "stage") -> str:
    """The runtime's first message to a handler on `row` of ledger `s` whose stage works `facets`, fresh or resuming the
    session `resumed`; no pod is reached."""
    (tmp_path / CACHE_NAME).write_text("<!-- p -->\n")
    eng = engagement_model("lab", "t", scope={"in": [{"kind": "host", "value": SI}]},
                           roe={"prohibited": ["denial of service"]})
    prep = cast(Any, SimpleNamespace(eng=eng, work=profiles(pair).work, owner=profiles(pair).owner, brief="", store=s, pod="p"))
    request = request_of("handler", scope_item=row, producer=producer, facets=facets,
                         resume=Resume(session_id=resumed, kind=kind) if resumed else None)
    return bare_runtime()._first_message(prep, tmp_path, lambda e: None, request, planner=planner)


def _left(msg: str) -> dict[str, int]:
    """The sections a first message names as left out, each with its count."""
    if "# Left out of this brief" not in msg:
        return {}
    named = msg.split("# Left out of this brief\n", 1)[1].split("\n", 1)[0].split(": ", 1)[1]
    return {name: int(n.rstrip(")")) for name, n in (part.split(" (") for part in named.split(", "))}


@pytest.mark.security
def test_row_read_returns_its_own_rows_section_and_refuses_another_row(tmp_path):
    """`row_read` returns a section of the handler's own row as the row's whole brief holds it, and none of another
    row's records; a subject that is another coverage row is refused."""
    ctx = worker_ctx(tmp_path, "handler")
    s = ctx.store
    seed(s, "h2")
    s.apply({"kind": "finding.add", "id": "F1", "title": "anon ftp", "severity": "medium", "artifact": "f1.md",
             "scope_item": "h1"})
    s.apply({"kind": "finding.add", "id": "F2", "title": "other box", "severity": "low", "artifact": "f2.md",
             "scope_item": "h2"})
    call = text_caller(mcp_over(ctx))
    page = call("row_read", section="findings")
    assert "F1" in page and "F2" not in page and page in SV.spawn_brief(*s.snapshot(), "h1")
    assert call("row_read", section="findings", subject="h2").startswith("REFUSED")
    assert "other box" not in call("row_read", section="findings", subject="F2")


@pytest.mark.security
def test_i3_a_fresh_and_a_resumed_stage_are_sent_the_orders_in_force_on_their_row(tmp_path):
    """I3: a fresh or resumed stage is sent the standing orders in force on its row, the planner's only while one directs,
    and a resumed one is told when none is left."""
    s = mk(tmp_path)
    s.apply({"kind": "scope.add", "section": "in", "entry_kind": "cidr", "value": "10.0.0.0/24", "source": "operator"})
    seed(s, SI, "10.0.0.6")
    s.apply({"kind": "order.add", "text": "no brute force on SMB", "rows": [SI]}, actor="operator")
    s.apply({"kind": "order.add", "text": "web only over the VPN", "rows": ["10.0.0.6"]}, actor="operator")
    s.apply({"kind": "order.add", "text": "leave the printers alone"}, actor="planner")

    def sent(resumed: str | None, planner: bool = True) -> list[str]:
        said = _first(tmp_path, s, resumed=resumed, planner=planner)
        return [o for o in ("no brute force on SMB", "web only over the VPN", "leave the printers alone") if o in said]
    for resumed in (None, "s-kept"):
        assert sent(resumed) == ["no brute force on SMB", "leave the printers alone"]
        assert sent(resumed, planner=False) == ["no brute force on SMB"]
    s.apply({"kind": "order.withdraw", "id": "O-1"}, actor="operator")
    assert sent(None) == sent("s-kept") == ["leave the printers alone"]
    assert "No standing order binds this row now." in _first(tmp_path, s, resumed="s-kept", planner=False)
    s.apply({"kind": "order.add", "text": "web only over the VPN", "rows": [SI], "source": "brief", "sentence": "web only over the VPN"},
            actor="coordinator")                                       # a stage in course that goes on reads the brief's too
    assert "web only over the VPN" in _first(tmp_path, s, resumed="s-kept", kind="steer") and sent(None) == [
        "web only over the VPN", "leave the printers alone"]


def test_a_reviewer_of_drafts_reads_the_orders_of_their_row(tmp_path):
    """It may run a step of a draft again, against the target."""
    d, draft = lab(tmp_path), f"findings/{SI}-x.md"
    handed_back(d)
    sync_ledger(d, s := add_finding(d), cfg=frozen_cfg())
    for text, rows in (("no brute force on SMB", [SI]), ("leave the printers alone", [])):
        s.apply({"kind": "order.add", "text": text, "rows": rows}, actor="operator")
    script, reviews = reviewer_script(lambda call: verdicts(f"/workspace/{draft}", *([row_verdict(SI)] if "Coverage verdict" in call["extra"] else [])))
    run_coordinator(d, script, {f"/workspace/{draft}": "# x\n"}, once=True)
    assert reviews and all(call["extra"].count("no brute force on SMB") == call["extra"].count("leave the printers alone") == 1 for call in reviews)


def test_a_lead_rows_first_message_holds_its_lead_the_hosts_sites_and_whose_work_is_whose(tmp_path, monkeypatch):
    """A lead row's first session reads its lead, the host's other sites with their rows and what is not its own; the
    host's declared step is listed on the host's row alone. The stage of the deeper look, begun fresh or by a session that
    goes on, reads the places of the host's open leads and findings by their topics, and no other stage does."""
    s = seed(mk(tmp_path), SI)
    s.apply(finding_event(SI, "upload", "unrestricted-upload", fix_site="/upload"))
    leads = [host_lead(s, SI, at, topic=topic) for at, topic in (("/login?user", "login"), ("/search?q", "query"))]
    [login, search] = lead_rows(s, SI, *leads)
    step = product_facet(s, SI, "nginx 1.18.0")
    said = _first(tmp_path, s, producer="first", facets=("F-003",), row=search)
    assert f"LEAD F-003 of host {SI}: the input at /search?q is a way in" in said
    assert on_a_line(said, "recorded by operator", "an odd reply at /search?q") and "site: /search?q" in said
    assert f"F-001 /upload: finding, on {SI}\n" in said and f"F-002 /login?user: lead, on {SI}#f-002\n" in said
    rules = ("declared steps about the host are the host row's", "A new signal is a lead of the host",
             "Another row of the host may be at work")
    assert all(x in said for x in rules) and step not in said
    own = _first(tmp_path, s)
    assert step in own and not any(x in own for x in rules)
    s.apply(finding_event(search, "export", "sqli-export", affected=f"https://{SI}/export?id"))
    s.apply({"kind": "facet.open", "scope_item": SI, "declared": "web-methodology/silent-inputs",
             "subject": {"per": "port", "key": "443/tcp", "label": "443/tcp"}, "title": "silent", "phase": "sweep",
             "closes": {"fact": "silent-inputs", "shape": "one-of", "values": ["all", "partial", "blocked"]},
             "do": "test them", "skill": "web-methodology", "digest": "a" * 8}, actor="coordinator")
    deeper = s.state["coverage"][0]["facets"][-1]["id"]
    places = ["  - F-002 login: /login?user", "  - F-003 query: /search?q", "  - F-001 other: /upload",
              f"  - F-004 query: https://{SI}/export?id"]

    def told() -> list[str]:
        return [_first(tmp_path, s, facets=(deeper,)), "\n".join(SV.stage_facet_lines(*s.snapshot(), SI, [deeper]))]
    assert all([x for x in text.splitlines() if x in places] == places and "an odd reply" not in text for text in told())
    others = (said, _first(tmp_path, s, facets=(step,)), _first(tmp_path, s, facets=("F-002",), row=login))
    assert not any(x in text for text in others for x in places)
    s.apply({"kind": "map.upsert_host", "host": SI, "addresses": ["10.9.0.5"]}, actor="coordinator")
    s.apply({"kind": "lead.add", "scope_item": "10.9.0.0/24", "host": "10.9.0.5", "site": "/api", "claim": "the API is open",
             "saw": "a key in its answer", "topic": "role"}, actor="operator")          # of a range, at an address the host holds
    places.insert(2, "  - F-005 role: /api")
    assert all([x for x in text.splitlines() if x in places] == places for text in told())
    assert f"F-005 /api: lead, on {SI}\n" in _first(tmp_path, s, facets=("F-002",), row=login)
    monkeypatch.setitem(SV.BRIEF_LIMITS, "leads", 3)
    assert all("  (2 more)" in text.splitlines() and places[2] in text and places[3] not in text for text in told())


def test_a_stage_about_one_domain_account_is_sent_the_directory_and_one_about_a_port_is_not(tmp_path):
    s = seed(mk(tmp_path), SI)
    s.apply({"kind": "map.upsert_host", "host": SI, "ports": ["445/tcp:smb"], "facts": [{"what": "domain", "value": "acme.lab"}]})
    s.apply({"kind": "directory.upsert", "domain": "acme.lab", "hosts": [SI], "users": [{"name": "svc_backup"}],
             "source": "evidence/ldap.txt"})
    ids = {}
    for per, key in (("account", "acme.lab/svc_backup"), ("port", "445/tcp")):
        s.apply({"kind": "facet.open", "scope_item": SI, "declared": f"ad-methodology/{per}", "subject": {"per": per, "key": key, "label": key},
                 "closes": {"fact": per, "shape": "names"}, "title": per, "phase": "recon", "do": "do it",
                 "skill": "ad-methodology", "digest": "a" * 8}, actor="coordinator")
        ids[per] = s.state["coverage"][0]["facets"][-1]["id"]
    left = {per: dict(SV.stage_brief(*s.snapshot(), SI, facets=[fid])[1]) for per, fid in ids.items()}
    assert "directory" in left["port"] and "directory" not in left["account"]


def test_the_last_hand_backs_notes_reach_the_stage_it_named_and_its_summary_any_other(tmp_path):
    """The notes of the row's last hand-back are sent whole to the stage that hand-back named (or a start whose
    producer is unknown); any other stage is sent its summary, the notes named among what was left out."""
    s = mk(tmp_path)
    seed(s, SI)
    spawn(s, SI, worker_id="worker:w1")
    ret(s, SI, summary="mapped the share", notes="the backup share takes guest; try its scripts next")
    named, unknown, other = (_first(tmp_path, s, producer=p) for p in ("handback", None, "planner"))
    assert all("try its scripts next" in m and "mapped the share" in m for m in (named, unknown))
    assert "try its scripts next" not in other and "mapped the share" in other and _left(other)["handback"] >= 1


@pytest.mark.parametrize(("pair", "order"), [("flag-hunt/lab", ["lead", "declared"]), ("pentest/lab", ["declared", "lead"])])
def test_a_stage_that_names_no_facet_is_sent_the_open_ones_in_the_order_its_kind_of_work_takes_them(tmp_path, pair, order):
    s = mk(tmp_path)
    seed(s, SI)
    s.apply({"kind": "facet.open", "scope_item": SI, "declared": "web-recon/vhosts", "subject": {"per": "row"},
             "closes": {"fact": "vhosts", "shape": "names"}, "title": "vhosts", "phase": "recon", "do": "read the names",
             "skill": "web-recon", "digest": "0" * 8}, actor="coordinator")
    s.apply({"kind": "lead.add", "scope_item": SI, "claim": "the backup share is readable to guests",
             "saw": "a listing with no login"}, actor="operator")
    said = _first(tmp_path, s, pair=pair).split("the facets this stage works:", 1)[1]
    at = {"lead": said.index("claim: the backup share"), "declared": said.index("do: read the names")}
    assert sorted(at, key=lambda k: at[k]) == order
