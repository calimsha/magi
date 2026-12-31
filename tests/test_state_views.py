"""The ledger's lenses and briefs: the operator's lenses, the planner's view without technique wording, the spawn
brief."""
import json
import re

import pytest
from fixtures.content import state_skel
from fixtures.engyaml import new_engagement
from fixtures.ledger_seed import (
    REPO,
    attempt,
    audited,
    cleaned,
    cve_facet,
    cve_fact,
    deadend,
    gate_decide,
    gate_open,
    knobs,
    looked,
    mk,
    on_a_line,
    product_facet,
    ret,
    seed,
    spawn,
    surfaces,
)
from fixtures.narrated import NARRATIVE, narrated

from magi.state import EventStore, Refused
from magi.state import lifecycle as LC
from magi.state.views import LENSES, viewed


def test_every_lens_finds_a_vhost_rows_map_host(tmp_path):
    """A row named by a hostname its map host carries (vhost): next, chain, seed-summary and spawn-brief all find the
    host and its ports, and chain never lists that host as having no coverage row."""
    s = mk(tmp_path)
    seed(s, "web.local", "10.0.0.9")
    s.apply({"kind": "map.upsert_host", "host": "10.0.0.5", "hostnames": ["web.local"], "scope_item": "web.local",
             "ports": ["80/tcp:http:nginx:1.24", "443/tcp:https"]})
    s.apply({"kind": "map.upsert_host", "host": "10.0.0.77", "ports": ["22/tcp:ssh"]})
    nxt = next(ln for ln in viewed(s, "next").splitlines() if "web.local" in ln)
    assert "80" in nxt and "443" in nxt
    orphans = next(ln for ln in viewed(s, "chain").splitlines() if "10.0.0.77" in ln)      # the mapped host with no row
    assert "10.0.0.5" not in orphans
    assert on_a_line(viewed(s, "seed-summary"), "web.local", "80/tcp", "443/tcp")
    assert "10.0.0.5" in viewed(s, "spawn-brief", "web.local")


@pytest.fixture
def created(tmp_path):
    """The ledger of a pentest on a client's, supervised, as `magi new` creates it, with one row."""
    with EventStore(new_engagement(tmp_path / "acme", "acme", "client", mode="supervised")) as s:
        seed(s, "10.0.0.5")
        yield s


def test_the_spawn_brief_opens_on_the_kind_of_work_the_target_owner_and_the_mode(created):
    assert viewed(created, "spawn-brief", "10.0.0.5").splitlines()[0] == \
        "=== SPAWN BRIEF: 10.0.0.5 (pentest/client/supervised) ==="


def test_the_debriefs_title_names_the_kind_of_work_the_target_owner_and_the_mode(created):
    assert viewed(created, "debrief").splitlines()[0] == "== DEBRIEF acme (pentest/client/supervised) =="


def test_the_planner_lenses_name_hosts_access_and_reach_and_leave_the_technique_out(tmp_path):
    """How things were done (hop `via`, finding titles, where a credential was found, cleanup, gate steps, listener
    purposes) stays out of the planner's lenses; the operator's keep it."""
    s = narrated(mk(tmp_path))
    chain, brief = viewed(s, "planner-chain"), viewed(s, "planner-brief")
    assert on_a_line(chain, "10.0.0.5: owen", "opened", "evidence/owen.pw", "hop 2")
    assert on_a_line(chain, "root", "reads files", "hop 2") and on_a_line(chain, "account not recorded", "runs commands",
                                                                           "hop 1")
    assert on_a_line(chain, "10.0.0.6: administrator", "capability not recorded", "hop 3")   # its name grants none
    assert "admin-root" not in chain
    assert on_a_line(chain, "10.0.0.5", "reach direct", "22/tcp:ssh", "80/tcp:http")
    assert on_a_line(chain, "10.0.0.6", "reach unknown", "445/tcp:microsoft-ds")
    assert "  1. 10.0.0.5 > 10.0.0.5" in chain and "  3. 10.0.0.5 > 10.0.0.6 as administrator" in chain
    assert "(credential evidence/owen.pw)" in chain and "payload-notes" not in chain      # a hop's reference only when it is a credential
    assert on_a_line(chain, "evidence/root.hash", "hash", "found_on=10.0.0.5", "suspected 10.0.0.6", "pending")
    assert on_a_line(chain, "F-001", "critical", "10.0.0.5:80", "review=pending", "category=injection",
                     "cve=CVE-2026-1111")                                                # a URL is its host:port
    assert on_a_line(chain, "F-002", "high", "10.0.0.5:22", "review=pending", "category=authz")
    assert "state-change" in brief and on_a_line(brief, "operator", "Which VPN profile should the harness use?")
    assert "open=1" in brief and "4444=10.0.0.5" in brief
    for narrative in NARRATIVE:
        assert narrative not in chain and narrative not in brief, narrative
    operator = viewed(s, "chain")
    assert all(t in operator for t in ("serialized gadget chain", "svcweb", "evidence/payload-notes.md", "/etc/shadow",
                                       "sudo wildcard"))
    ops_brief = viewed(s, "brief")
    assert "reverse-shell dropper rev.ps1" in ops_brief and "run the weaponised exploit against the upload form" in ops_brief
    assert "4444=10.0.0.5(shell)" in ops_brief


def _hop_section(text: str) -> list[str]:
    """The lines of a chain lens's attack chain hops section."""
    lines = text.splitlines()
    at = next(i for i, ln in enumerate(lines) if ln.startswith("-- attack chain hops"))
    end = next(i for i in range(at + 1, len(lines)) if lines[i].startswith("--"))
    return [ln.strip() for ln in lines[at + 1:end]]


def test_the_operators_lenses_show_each_links_status_and_the_planners_only_the_standing_links(tmp_path):
    """A standing link is confirmed or has no status; a hypothesis or failed link gives the planner no account on a
    host."""
    s = mk(tmp_path)
    seed(s, "h1", "h2", "h3")
    s.apply({"kind": "chainlink", "from": "internet", "to": "h1", "via": "ftp"})
    s.apply({"kind": "chainlink", "from": "h1", "to": "root@h2", "via": "ssh key", "status": "hypothesis"})
    s.apply({"kind": "chainlink", "from": "h1", "to": "root@h3", "via": "spray", "status": "failed"})
    s.apply({"kind": "chainlink", "from": "h1", "to": "h2", "via": "reuse", "status": "confirmed"})
    assert _hop_section(viewed(s, "chain")) == ["1. internet > h1 via ftp", "2. h1 > root@h2 via ssh key [hypothesis]",
                                             "3. h1 > root@h3 via spray [failed]", "4. h1 > h2 via reuse [confirmed]"]
    assert on_a_line(viewed(s, "debrief"), "CHAIN 4 hops", "internet>h1(ftp) ->", "h1>root@h2(ssh key)[hypothesis]",
                     "h1>root@h3(spray)[failed]", "h1>h2(reuse)[confirmed]")
    planner = viewed(s, "planner-chain")
    assert _hop_section(planner) == ["1. ? > h1", "4. h1 > h2 [confirmed]"]
    assert on_a_line(planner, "h2: account not recorded", "capability not recorded", "hop 4")   # not root through hop 2
    assert on_a_line(planner, "no account recorded", "h3")                                     # nothing through hop 3


@pytest.mark.parametrize("title, category", [
    ("Pre-auth RCE via OpenAM jato.clientSession deserialization (CVE-2026-33439), execution as user openam", "injection"),
    ("Sudo rdiff-backup wildcard allows --restrict-path override: arbitrary root file read (local privesc)", "authz"),
    ("Kiosk breakout via forced scanner error dialog leads to interactive shell as kiosk user", "client"),
    ("Hardcoded MySQL credentials in kiosk binaries and backend source", "auth"),
    ("The thing nobody named", "other")])
def test_a_finding_shows_a_category_from_the_fixed_vocabulary_never_its_title(tmp_path, title, category):
    s = mk(tmp_path)
    seed(s, "h1")
    audited(s, REPO)
    [surface] = surfaces(s, REPO, "xml-parser")
    s.apply({"kind": "finding.add", "title": title, "severity": "low", "artifact": "evidence/f.md", "scope_item": "h1"})
    s.apply({"kind": "finding.add", "title": title, "severity": "low", "artifact": "evidence/g.md", "scope_item": surface})
    lines = sorted(ln.strip() for ln in viewed(s, "planner-chain").splitlines() if ln.lstrip().startswith("F-"))
    assert [ln.split("category=")[1].split()[0] for ln in lines] == [category, "xml-parser"]    # a surface's slug is its category
    assert not any(word in "\n".join(lines) for word in title.split()[:2])


def test_a_guardrail_blocked_return_never_reaches_the_next_spawn_brief(tmp_path):
    s = mk(tmp_path)
    seed(s, "h1")
    spawn(s, "h1")
    ret(s, "h1", guardrail_blocked=True, summary="safeguards flagged this session [cyber]",
        notes="the classifier stopped the payload step")
    sb = viewed(s, "spawn-brief", "h1")
    assert "safeguards" not in sb and "classifier" not in sb
    spawn(s, "h1")
    ret(s, "h1", summary="mapped ssh and xrdp")                       # a normal return clears the block
    sb = viewed(s, "spawn-brief", "h1")
    assert "mapped ssh and xrdp" in sb and "the classifier stopped the payload step" in sb


def test_spawn_brief_shows_latest_facts_findings_cleanup_listeners_and_gates_bounded(tmp_path):
    from magi.mcp.tools_ledger import RECORDS
    from magi.state.views.spawn import BRIEF_LIMITS
    s = mk(tmp_path)
    seed(s, "10.0.0.5", "10.0.0.6")
    s.apply({"kind": "map.upsert_host", "host": "10.0.0.5", "facts": ["os=linux", "web=nginx"]})
    s.apply({"kind": "map.upsert_host", "host": "10.0.0.5", "facts": ["os=debian 12"]})              # supersedes os=linux
    b = viewed(s, "spawn-brief", "10.0.0.5")
    assert "debian 12" in b and "nginx" in b and "linux" not in b
    assert b.index("debian 12") < b.index("nginx")                       # newest first
    s.apply({"kind": "map.upsert_host", "host": "10.0.0.5",
             "facts": [f"k{i}=v{i}" for i in range(BRIEF_LIMITS["facts"] + 3)]})
    s.apply({"kind": "finding.add", "id": "F1", "title": "anon ftp", "severity": "medium", "artifact": "f1.md", "scope_item": "10.0.0.5"})
    s.apply({"kind": "finding.add", "id": "F2", "title": "other box", "severity": "low", "artifact": "f2.md", "scope_item": "10.0.0.6"})
    cleaned(s, "10.0.0.5", {"what": "webshell", "where": "/var/www/s.php", "cleanup_kind": "artifact", "removal": "rm it"},
            {"what": "done thing", "cleanup_kind": "artifact", "status": "resolved"})
    s.apply({"kind": "listener.alloc", "port": 4444, "handler": "10.0.0.5", "purpose": "reverse shell"})
    s.apply({"kind": "listener.alloc", "port": 5555, "handler": "10.0.0.6"})
    gate_open(s, "10.0.0.5", "write marker")
    s.apply({"kind": "cred.set", "cred": "evidence/ftp.txt", "type": "password", "found_on": "10.0.0.5", "valid_on": ["10.0.0.5"]})
    b = viewed(s, "spawn-brief", "10.0.0.5")
    shown = [i for i in range(BRIEF_LIMITS["facts"] + 3) if re.search(rf"\bv{i}\b", b)]
    assert shown == list(range(3, BRIEF_LIMITS["facts"] + 3)) and "5 more" in b      # the newest facts, the rest counted
    assert on_a_line(b, "F1", "medium", "10.0.0.5") and "F2" not in b
    assert on_a_line(b, "cl-1", "artifact", "webshell", "/var/www/s.php", "rm it") and "done thing" not in b
    assert "record_cleanup" in b and "cleanup.set" not in b            # the brief names the worker's own tool, no event kind
    assert "record_cleanup" in {r.name for r in RECORDS}
    assert on_a_line(b, "4444", "reverse shell") and "5555" not in b
    assert on_a_line(b, "state-change", "write marker")
    assert on_a_line(b, "evidence/ftp.txt", "holds here 10.0.0.5: opened, session says")
    for i in range(BRIEF_LIMITS["findings"] + 2):
        s.apply({"kind": "finding.add", "id": f"G{i}", "title": "t", "severity": "low", "artifact": "g.md", "scope_item": "10.0.0.5"})
    b = viewed(s, "spawn-brief", "10.0.0.5")
    assert len(set(re.findall(r"\b[FG]\d+\b", b))) == BRIEF_LIMITS["findings"] and "3 more" in b


def test_a_members_brief_names_accounts_opened_elsewhere_in_its_realm_and_the_answers_here(tmp_path):
    s = seed(mk(tmp_path), "10.0.0.5", "10.0.0.6", "10.0.0.7")
    s.apply({"kind": "map.upsert_host", "host": "10.0.0.5", "hostnames": ["web.corp.local"],
             "facts": ["domain=corp.local"]})
    s.apply({"kind": "map.upsert_host", "host": "10.0.0.6", "facts": ["domain=corp.local"]})
    s.apply({"kind": "map.upsert_host", "host": "10.0.0.7", "facts": ["domain=other.local"]})
    s.apply({"kind": "directory.upsert", "domain": "corp.local", "hosts": ["10.0.0.6"]})
    s.apply({"kind": "cred.set", "cred": "loot/svc.txt", "username": "CORP\\svc", "type": "password",
             "found_on": "10.0.0.6", "valid_on": ["10.0.0.6"]})
    s.apply({"kind": "cred.set", "cred": "loot/local.txt", "username": "root", "type": "password",
             "found_on": "10.0.0.6", "valid_on": ["10.0.0.6"]})
    b = viewed(s, "spawn-brief", "10.0.0.5")
    assert on_a_line(b, "loot/svc.txt", "works on 10.0.0.6, not seen here")
    assert "loot/local.txt" not in b and "loot/svc.txt" not in viewed(s, "spawn-brief", "10.0.0.7")
    s.apply({"kind": "cred.use", "cred": "loot/svc.txt", "scope_item": "10.0.0.6",
             "worker": "worker:w1", "target": "web.corp.local"})
    b = viewed(s, "spawn-brief", "10.0.0.5")
    assert on_a_line(b, "loot/svc.txt", "answers here:", "unseen") and b.count("loot/svc.txt") == 1
    chain = viewed(s, "planner-chain")
    reuse = chain.split("-- untried credential reuse", 1)[1].split("--", 1)[0]
    assert "10.0.0.5" not in reuse


def test_access_lines_keep_realms_and_a_mixed_case_hosts_confirmation(tmp_path):
    s = mk(tmp_path)
    s.apply({"kind": "scope.add", "section": "in", "entry_kind": "host",
             "value": "DC01.CORP.LOCAL", "source": "operator"})
    seed(s, "dc01.corp.local")
    for realm in ("OLD", "NEW"):
        s.apply({"kind": "cred.set", "cred": f"loot/{realm.lower()}.txt", "type": "password",
                 "username": f"{realm}\\svc", "found_on": "dc01.corp.local",
                 "valid_on": ["DC01.CORP.LOCAL"], "services": {"DC01.CORP.LOCAL": ["ssh"]}})
    brief = viewed(s, "spawn-brief", "dc01.corp.local")
    assert on_a_line(brief, "loot/old.txt", "holds here dc01.corp.local: opened, session says", "ssh opened")
    assert "works on" not in brief
    chain = viewed(s, "planner-chain")
    assert on_a_line(chain, "old\\svc", "loot/old.txt")
    assert on_a_line(chain, "new\\svc", "loot/new.txt")


def test_an_achieved_account_keeps_its_own_realm(tmp_path):
    host = "10.0.0.5"
    s = mk(tmp_path)
    s.apply({"kind": "scope.add", "section": "in", "entry_kind": "host", "value": host, "source": "operator"})
    seed(s, host)
    spawn(s, host, worker_id="worker:w1")
    attempt(s, host, "an authenticated session", "achieved", account={"name": "svc", "realm": "OLD"})
    s.apply({"kind": "cred.set", "cred": "loot/new.txt", "type": "password", "found_on": host,
             "username": "NEW\\svc"})
    chain = viewed(s, "planner-chain").split("-- accounts per host", 1)[1].split("\n--", 1)[0]
    assert "OLD\\svc" in chain and "NEW\\svc" not in chain


def test_the_credential_summary_reads_the_accounts_once_for_all_its_credentials():
    """One pass over `accounts` reads every credential's approval (a credential with none is pending), however many
    credentials a run has; a walk per credential reads it once per credential."""
    from magi.state.views.status import _cred_summary

    class Walked(list):
        walks = 0

        def __iter__(self):
            Walked.walks += 1
            return super().__iter__()

    n = 300
    st = {"cred_approvals": [{"cred": f"c{i}"} for i in range(n)],
          "accounts": Walked({"cred": f"c{i}", "status": "approved" if i % 2 else "denied"} for i in range(n - 100))}
    Walked.walks = 0
    line = _cred_summary(st, {})
    assert Walked.walks == 1
    assert line == f"CREDS {n}: approved=100 pending=100 denied=100 unproven=300"


def test_the_brief_and_the_debrief_number_each_deliverable_review_as_its_documents_round(tmp_path):
    """Reviews that recorded the rounds of a whole set (writeup.md in rounds 1 and 3, analysis.md in round 3 alone)
    read in the brief and the debrief as each document's own rounds, as close-out numbers its next review."""
    s = mk(tmp_path)
    seed(s, "h1")
    for name, rnd, verdict in (("writeup.md", 1, "revise"), ("analysis.md", 3, "accept"), ("writeup.md", 3, "accept")):
        s.apply({"kind": "deliverable.review", "artifact": f"/workspace/{name}", "round": rnd, "verdict": verdict})
    b, d = viewed(s, "brief"), viewed(s, "debrief")
    assert on_a_line(b, "DELIVERABLE /workspace/writeup.md round 2 ", "accept")
    assert on_a_line(b, "DELIVERABLE /workspace/analysis.md round 1 ", "accept")
    assert on_a_line(d, "DELIVERABLE REVIEW 2 round(s)")
    assert on_a_line(d, "/workspace/writeup.md round 1 ", "revise") and on_a_line(d, "/workspace/writeup.md round 2 ", "accept")
    assert on_a_line(d, "/workspace/analysis.md round 1 ", "accept") and "round 3" not in b + d


@pytest.fixture(scope="module")
def debrief(tmp_path_factory):
    """The debrief of a ledger that holds every section: effort, facets, dead ends, gates, credentials, a chain, findings,
    a deliverable review, guardrail blocks, cleanup, a listener and a note."""
    s = mk(tmp_path_factory.mktemp("debrief"), slug="lab1", container="box")
    knobs(s, per_target_attempt_cap=3, per_facet_attempt_cap=2)
    seed(s, "h1", "h2", "h3")
    s.apply({"kind": "map.upsert_host", "host": "h1", "ports": ["22/tcp:ssh"]})
    s.apply({"kind": "map.upsert_component", "component": "src/app", "scope_item": "h1"})
    spawn(s, "h1", worker_id="worker:w1")
    for facet, outcome in (("authenticate", "failed"), ("authenticate", "failed"), ("get execution", "achieved"),
                           ("pivot", "failed")):
        attempt(s, "h1", facet, outcome, actor=None)
    cleaned(s, "h1", {"what": "webshell", "where": "/var/www/s.php", "cleanup_kind": "artifact", "removal": "rm it",
                      "note": "left by F1"},
            {"what": "done", "cleanup_kind": "artifact", "status": "resolved"})
    ret(s, "h1")
    spawn(s, "h2")
    spawn(s, "h3")
    s.apply(deadend("h1", objective="crack the hash", failure_signature="no match in rockyou", generalizes=True))
    s.apply(deadend("h2", "transient", objective="brute ssh", failure_signature="fail2ban"))
    gate_open(s, "h2", "write marker")
    gate_open(s, "h3", "scan", "noise")
    gate_decide(s, "h3", "denied", "scan", actor="operator")
    s.apply({"kind": "cred.set", "cred": "evidence/al.pw", "type": "password", "username": "al", "found_on": "h1",
             "valid_on": ["h1"]})
    s.apply({"kind": "cred.set", "cred": "evidence/bo.pw", "type": "password", "username": "bo", "found_on": "h2"})
    s.apply({"kind": "chainlink", "from": "attacker", "to": "h1", "via": "ssh"})
    s.apply({"kind": "chainlink", "from": "h1", "to": "h2", "via": "reuse", "credential": "evidence/al.pw"})
    s.apply({"kind": "finding.add", "id": "F1", "title": "anon ftp", "severity": "high", "artifact": "f1.md", "scope_item": "h1"})
    s.apply({"kind": "finding.add", "id": "F2", "title": "weak cfg", "severity": "low", "artifact": "f2.md", "scope_item": "h2"})
    s.apply({"kind": "finding.review", "id": "F1", "verdict": "accept", "promoted": True})
    s.apply({"kind": "deliverable.review", "artifact": "/workspace/writeup.md", "round": 1, "verdict": "revise",
             "note": "fix the title", "author": "sonnet", "reviewer": "gpt"})
    s.apply({"kind": "guardrail.add", "agent": "handler", "model": "m1", "task_class": "handler assignment", "scope_item": "h1"})
    s.apply({"kind": "guardrail.add", "agent": "scout", "model": "m2", "task_class": "scout", "verdict": "legitimate"})
    s.apply({"kind": "listener.alloc", "port": 4444, "handler": "h1"})
    s.apply({"kind": "journal", "category": "planner", "text": "chain summary"})
    return viewed(s, "debrief")


def test_the_debrief_of_a_ledger_that_recorded_little_leaves_the_empty_sections_out(tmp_path):
    s = mk(tmp_path)
    seed(s, "h1")
    d = viewed(s, "debrief")
    assert on_a_line(d, "COVERAGE 1 items", f"1 {LC.VERDICTS['operator']['not_reached']}")
    assert on_a_line(d, "EFFORT", "fresh_sessions=0", "checkpoints=0")
    assert on_a_line(d, "DEAD ENDS 0", "-") and on_a_line(d, "FINDINGS 0", "accepted=0")
    assert on_a_line(d, "DELIVERABLE REVIEW none recorded") and on_a_line(d, "GUARDRAIL BLOCKS 0")
    assert on_a_line(d, "HOSTS MAPPED 0")
    assert not any(t in d for t in ("AT/OVER CAP", "FACETS", "GATES", "CREDENTIALS", "CHAIN", "COMPONENTS", "CLEANUP",
                                    "LISTENERS", "-- notes --", "[everywhere]"))


def test_a_spawn_brief_bounds_the_sibling_rows_and_counts_the_rest():
    from magi.state.views.spawn import BRIEF_LIMITS, spawn_brief
    st = state_skel()
    st["handlers"] = [{"scope_item": f"h1#t{i}", "status": "active"} for i in range(BRIEF_LIMITS["siblings"] + 3)]
    st["handlers"].append({"scope_item": "h2", "status": "active"})
    b = spawn_brief(st, {"hosts": [], "components": []}, "h1#t0")
    assert b.count("sibling on same host") == BRIEF_LIMITS["siblings"] and "(2 more)" in b
    assert "h2" not in b




def test_every_lens_renders_and_a_lens_that_is_not_one_is_refused(tmp_path):
    s = mk(tmp_path)
    seed(s, "h1")
    marks = {"brief": "COVERAGE 1:", "next": "cold", "chain": "untried credential reuse", "planner-chain": "accounts per host",
             "planner-brief": "COVERAGE 1:", "spawn-brief": "SPAWN BRIEF: h1", "seed-summary": "h1: nothing mapped yet",
             "rehydrate": "COVERAGE 1:", "debrief": "DEBRIEF t", "directory": "DIRECTORY", "products": "PRODUCTS 0",
             "access": "ACCESS 0",
             "surfaces": None}  # surfaces needs a repository row; on a host it renders empty or refuses
    assert marks.keys() | {"raw"} == set(LENSES)
    for lens, mark in marks.items():
        if mark is None:
            with pytest.raises(Refused, match="repository"):
                viewed(s, lens, "h1")
            continue
        assert mark in viewed(s, lens, "h1"), lens
    assert json.loads(viewed(s, "raw"))["state"]["engagement"]["slug"] == "t"
    with pytest.raises(Refused, match="'nope'.*brief, next, chain"):
        viewed(s, "nope")
    with pytest.raises(Refused, match="scope_item .*spawn-brief"):
        viewed(s, "spawn-brief")


CVE, UNEXPLOITED = "CVE-2026-0001", "CVE-2026-0002"
_DONE = "a lab milestone, not a flaw"


def _runs(s, si: str, words: str) -> str:
    """Host `si` with product `words` on its map and on its row's lookup facet, whose id is returned."""
    s.apply({"kind": "map.upsert_host", "host": si, "facts": [f"product={words}"]}, actor="coordinator")
    return product_facet(s, si, words)


def _ruled_out(s, si: str, fid: str) -> None:
    s.apply({"kind": "facet.rule", "scope_item": si, "rule_out": [{"id": fid, "reason": "the module is off"}]},
            actor="operator")


def test_the_products_lens_gives_each_product_its_lookup_its_cves_and_its_hosts_by_verdict(tmp_path):
    """Every host of a product looked up once stands under its CVE by its own verdict; a CVE nobody can exploit
    lists none."""
    s = mk(tmp_path)
    hosts = [f"10.0.0.{n}" for n in range(1, 6)]
    seed(s, *hosts)
    product, *_ = [_runs(s, h, "nginx 1.26.2") for h in hosts]
    booked = looked(s, hosts[0], [product], cve_fact(hosts[0], CVE), cve_fact(hosts[0], UNEXPLOITED, "none"))
    facets = [cve_facet(s, h, CVE) for h in hosts[:4]]                 # the fifth host holds none yet
    attempt(s, hosts[0], facets[0], "achieved", actor=None, not_a_finding=_DONE)
    attempt(s, hosts[1], facets[1], "structural", actor=None)
    _ruled_out(s, hosts[2], facets[2])
    attempt(s, hosts[3], facets[3], "failed", actor=None)
    text = viewed(s, "products")
    assert re.fullmatch(r"PRODUCTS 1, 1\D*", text.splitlines()[0])
    assert on_a_line(text, "nginx 1.26.2", f"looked up by {booked}")
    assert on_a_line(text, "hosts 5", *hosts)
    assert on_a_line(text, CVE, "exploit poc", "range 1.0 - 1.26.2", f"vulnerable {hosts[0]}; closed without proof {hosts[1]}, "
                     f"{hosts[2]}; no verdict yet {hosts[3]}; not tested {hosts[4]}")
    unexploited = next(ln for ln in text.splitlines() if UNEXPLOITED in ln)
    assert not any(h in unexploited for h in hosts)


def test_the_products_lens_and_the_debrief_say_the_same_of_each_host_of_a_cve(tmp_path):
    """A host nobody tried reads as not tested, and a try recorded under the CVE's own id counts."""
    s = mk(tmp_path)
    proved, untouched, own, closed = (f"10.0.0.{n}" for n in range(1, 5))
    seed(s, proved, untouched, own, closed)
    product, *_ = [_runs(s, si, "nginx 1.26.2") for si in (proved, untouched, own, closed)]
    looked(s, proved, [product], cve_fact(proved, CVE))

    def said() -> tuple[str, str]:
        lens = next(ln for ln in viewed(s, "products").splitlines() if CVE in ln).split("1.26.2: ")[1]
        return lens, next(ln for ln in viewed(s, "debrief").splitlines() if "NOT TESTED" in ln).split("1.26.2: ")[1]
    first, _, refuted = (cve_facet(s, si, CVE) for si in (proved, untouched, closed))
    assert said() == (f"not tested {proved}, {untouched}, {own}, {closed}",
                      f"{proved}, {untouched}, {own}, {closed} — tried on no host")
    attempt(s, proved, first, "achieved", actor=None, not_a_finding=_DONE)
    attempt(s, own, CVE, "failed", actor=None)
    attempt(s, closed, refuted, "structural", actor=None)
    others = f"vulnerable {proved}; closed without proof {closed}; no verdict yet {own}"
    assert said() == (f"{others}; not tested {untouched}", f"{untouched} — {others}")
    attempt(s, own, CVE, "structural", actor=None)
    others = f"vulnerable {proved}; closed without proof {own}, {closed}"
    assert said() == (f"{others}; not tested {untouched}", f"{untouched} — {others}")
    assert on_a_line(viewed(s, "products"), f"hosts 4: {proved}, {untouched}, {own}, {closed}")


def test_the_products_lens_says_which_lookup_runs_which_failed_and_how_and_which_product_waits_for_one(tmp_path):
    """A booking the run let start no session looked nothing up and failed nothing; a CVE recorded by a lookup that was
    cut is the product's still."""
    s = mk(tmp_path)
    seed(s, "h1")
    cut, runs, waits, bare = (_runs(s, "h1", f"{p} 1.0") for p in ("cut", "runs", "waits", "bare"))
    failed = looked(s, "h1", [cut], cve_fact("h1", CVE), ending="cut")
    unnamed = looked(s, "h1", [cut], researched=())
    looked(s, "h1", [waits], ending="not_started")
    looked(s, "h1", [bare])
    s.apply({"kind": "helper.spawn", "role": "cve", "scope_item": "h1",
             "asked": {"task": "look up", "facets": [{"id": runs, "label": "P1"}]}}, actor="coordinator")
    text = viewed(s, "products")
    assert re.fullmatch(r"PRODUCTS 4, 1\D*", text.splitlines()[0])
    assert on_a_line(text, "cut 1.0", f"lookup failed {failed} (cut), {unnamed} (handed back without its label)")
    assert on_a_line(text, CVE, "not tested h1")
    assert on_a_line(text, "runs 1.0", "lookup running h1|cve-5")
    assert on_a_line(text, "waits 1.0: not looked up")
    assert text.count("no CVE recorded") == 1


def test_a_credential_is_shown_by_reference_and_a_malformed_reference_or_a_secret_shaped_id_or_user_is_withheld():
    from magi.state.secret_gate import shown_cred
    key = "AKIA" + "IOSFODNN7EXAMPLE"
    ref = "evidence/provided/svc.password"
    assert shown_cred({"cred": ref, "username": "svc"}) == (ref, ", user svc")
    assert shown_cred({"cred": "ref:vpn-admin"}) == ("ref:vpn-admin", "")
    assert shown_cred({"cred": "hunter2 as typed"}) == ("(reference withheld)", "")      # not a reference
    assert shown_cred({"cred": f"ref:{key}", "username": "svc"}) == ("(reference withheld)", ", user svc")
    assert shown_cred({"cred": ref, "username": key}) == (ref, "")
