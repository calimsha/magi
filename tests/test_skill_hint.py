"""The skill hint (mcp/skillhint.py): a catch-all handler's record of a service, a credential or a finding ends
with the skill material, not opened in its session, that may cover what the record names; past its share for new
material it asks for the hand-back instead. Over a synthetic corpus, so what matches is the test's own."""
from __future__ import annotations

import sqlite3

from fixtures.content import write_skill
from fixtures.runtime import (
    ScriptedSession,
    capture_contexts,
    drive_session,
    end,
    fake_hub,  # noqa: F401  (autouse: run_worker serves its MCP from an in-memory hub)
    fast_guard,
    run_worker,
    runtime_over,
    serve,
)
from fixtures.worker import async_text_caller, drafts_pod, mcp_over, text_caller, worker_ctx

from magi.mcp.skillhint import LABEL_MAX, QUERIES
from magi.mcp.worker import WorkerContext, build_worker_mcp
from magi.runtime.base import SessionEvent
from magi.runtime.context_budget import Line
from magi.runtime.request import Resume
from magi.skills.service import SPREAD_FILES, Open, SkillsService
from magi.state import rows as RW

REDIS = Open("internal-methodology", "databases-redis")
SPINE = Open("internal-methodology")
REDIS_PORT = {"host": "h1", "ports": ["6379/tcp:redis"]}
MEMCACHED_PORT = {"host": "h1", "ports": ["11211/tcp:memcached"]}


def _corpus(root) -> SkillsService:
    """Redis is routed by the spine and covered by a reference, memcached by the spine alone; noise-methodology
    spreads `http` and `ssh` over more files than a strict search keeps."""
    write_skill(root, "internal-methodology", body="# Internal\nA redis service: references/databases-redis.md.\n"
                                                   "A memcached service answers stats in the clear.",
                refs={"middleware": "# Middleware\n## Tomcat\nThe tomcat manager deploys a war.",
                      "databases-redis": "# Redis\nAn unauthenticated redis writes files."})
    write_skill(root, "web-config", refs={"known-products": "# Products\n## Tomcat\nApache tomcat manager defaults, "
                                                             "its password included.\n"
                                                             "## Jenkins\nThe jenkins script console runs groovy."})
    write_skill(root, "cicd-methodology", refs={"jenkins": "# Jenkins\nThe script console runs groovy on jenkins."})
    write_skill(root, "noise-methodology", refs={f"n{i}": "# Noise\nhttp and ssh everywhere"
                                                 for i in range(SPREAD_FILES + 1)})
    return SkillsService(root)


def _handler(tmp_path) -> WorkerContext:
    """A handler session on row h1, which names no track, over the synthetic corpus."""
    ctx = worker_ctx(tmp_path, "handler")
    ctx.skills = _corpus(tmp_path / "skills")
    return ctx


def _names(reply: str) -> bool:
    """Whether a reply names skill material."""
    return "skill_ref(" in reply or "skill_load(" in reply


def _bare(reply: str) -> bool:
    """Whether a map record was made and its reply names no skill material."""
    return reply.startswith("recorded 1 of 1 entries\nmap ") and not _names(reply)


def test_a_record_of_a_service_names_the_unopened_reference_that_covers_it(tmp_path):
    """The spine of internal-methodology routes redis too, but a reference covers it: the spine is not named."""
    ctx = _handler(tmp_path)
    reply = text_caller(build_worker_mcp(ctx))("record_map", hosts=[REDIS_PORT])
    assert "\nmap h1" in reply and REDIS.call in reply and "next_refs" not in reply and SPINE.call not in reply
    assert [p["port"] for p in RW.hosts(ctx.store.map)[0]["ports"]] == [6379]


def test_a_record_matching_only_opened_files_adds_no_line(tmp_path):
    """An opened reference leaves its query nothing to name, the spine of its skill included, which is named only for
    what no reference covers (memcached here), and not once it is opened too."""
    ctx = _handler(tmp_path)
    call = text_caller(build_worker_mcp(ctx))
    call("skill_ref", skill="internal-methodology", name="databases-redis")
    assert _bare(call("record_map", hosts=[REDIS_PORT]))
    assert SPINE.call in call("record_map", hosts=[MEMCACHED_PORT])
    call("skill_load", name="internal-methodology")
    assert _bare(call("record_map", hosts=[MEMCACHED_PORT]))


def test_a_spread_term_alone_adds_no_line_and_beside_a_product_the_product_is_searched(tmp_path):
    """`http` and `ssh` are in more files than a strict search keeps: a port named by them alone points nowhere, and
    an http port of Apache Tomcat searches Apache Tomcat, both words required."""
    call = text_caller(build_worker_mcp(_handler(tmp_path)))
    assert _bare(call("record_map", hosts=[{"host": "h1", "ports": ["80/tcp:http", "22/tcp:ssh"]}]))
    reply = call("record_map", hosts=[{"host": "h1", "ports": ["8080/tcp:http:Apache Tomcat:9.0.30"]}])
    assert "skill_ref('web-config', 'known-products')" in reply and "'middleware'" not in reply


def test_a_findings_title_names_nothing_and_its_affected_url_names_what_covers_its_route(tmp_path):
    ctx = _handler(tmp_path)
    call = text_caller(mcp_over(ctx, drafts_pod("findings/h1-a.md", "findings/h1-b.md")))
    base = {"title": "Jenkins script console", "severity": "low", "artifact": "evidence/a.txt",
            "root_cause": "script-console-rce"}
    titled = call("record_finding", **base, draft="findings/h1-a.md")
    assert "F-001" in titled and not _names(titled)
    routed = call("record_finding", **base, draft="findings/h1-b.md", affected="http://h1:8080/script/console")
    assert "skill_ref('cicd-methodology', 'jenkins')" in routed


def test_a_hint_says_a_findings_path_alone(tmp_path):
    """Of a finding's affected URL the hint says the path alone, never its userinfo or its query, a session id no
    redaction rule reads included."""
    ctx = worker_ctx(tmp_path, "handler", type_="client", mode="supervised")
    ctx.skills = _corpus(tmp_path / "skills")
    call = text_caller(mcp_over(ctx, drafts_pod("findings/h1-a.md")))
    secrets = ("Pw4h1nt", "Tk3n9z", "Sx81qa")
    routed = call("record_finding", title="Script console", severity="low", artifact="evidence/a.txt",
                  root_cause="script-console-rce", draft="findings/h1-a.md",
                  affected=f"http://admin:{secrets[0]}@h1:8080/script/console?sid={secrets[2]}&token={secrets[1]}")
    [hint] = [line for line in routed.splitlines() if _names(line)]
    assert "skill_ref('cicd-methodology', 'jenkins')" in hint and "/script/console" in hint
    assert not [s for s in secrets if s in hint]


def test_what_the_hint_says_of_a_field_is_on_its_own_line_without_control_characters_and_within_its_cap(tmp_path):
    """A product holding an escape sequence and a line break, and running on past LABEL_MAX characters, is said on the
    hint's line, with neither, and cut."""
    call = text_caller(build_worker_mcp(_handler(tmp_path)))
    product = "Apache\x1b[2J\r\nTomcat " + "9" * 2 * LABEL_MAX
    reply = call("record_map", hosts=[{"host": "h1", "ports": [{"port": 8080, "service": "http", "product": product}]}])
    (line,) = [line for line in reply.splitlines() if _names(line)]
    assert "8080/tcp Apache [2J Tomcat 9" in line and "\x1b" not in reply and "9" * LABEL_MAX not in reply


def test_a_record_runs_its_first_distinct_queries_only_while_its_hint_lacks_files(tmp_path, monkeypatch):
    """Of a record's fields the hint runs the first QUERIES distinct queries at most, one at a time, and none once it
    has its two files to name."""
    ctx = _handler(tmp_path)
    ran: list[str] = []
    covering = SkillsService.covering

    def counted(self, query):
        ran.append(query)
        return covering(self, query)
    monkeypatch.setattr(SkillsService, "covering", counted)
    call = text_caller(build_worker_mcp(ctx))
    assert _bare(call("record_map", hosts=[{"host": "h1", "ports": [f"{9000 + i}/tcp:svc{chr(97 + i)}" for i in range(QUERIES + 2)]}]))
    assert len(ran) == QUERIES
    ran.clear()
    reply = call("record_map", hosts=[{"host": "h1", "ports": ["6379/tcp:redis", "11211/tcp:memcached", "8080/tcp:jenkins"]}])
    assert REDIS.call in reply and SPINE.call in reply and ran == ["redis", "memcached"]


def test_past_its_share_for_new_material_the_hint_asks_for_the_hand_back(tmp_path):
    """The share is the line's mark (half of 150k here). An event with no gauge leaves the gauge as it was."""
    ctx = _handler(tmp_path)
    seen: list[str] = []

    async def step(session, text):
        call = async_text_caller(build_worker_mcp(ctx))
        for gauge in ({"used": 50_000}, {"used": 100_000}, {}, {"used": 0}):
            session.emit(SessionEvent("usage", "", {**gauge, "size": 1_000_000}))
            seen.append(await call("record_map", hosts=[REDIS_PORT]))
        await call("handback", summary="mapped redis")
        return end("handed back")
    drive_session(ctx, ScriptedSession(step), retire=Line(tokens=150_000, mark=0.5))
    under, past, unreported, emptied = seen
    assert REDIS.call in under and "next_refs" not in under
    assert REDIS.call in past and "next_objective" in past and "next_skill='internal-methodology'" in past
    assert "next_refs=['internal-methodology/databases-redis']" in past
    assert "next_refs" in unreported and REDIS.call in emptied and "next_refs" not in emptied


def test_a_hint_that_fails_leaves_the_record_and_its_reply(tmp_path, monkeypatch):
    """A hint that fails is a status line, and a status line that fails as well leaves the reply as the record made
    it."""
    ctx = _handler(tmp_path)
    notices: list[str] = []
    ctx.on_notice = notices.append

    def broken(self, query):
        raise sqlite3.OperationalError("disk I/O error")
    monkeypatch.setattr(SkillsService, "covering", broken)
    call = text_caller(build_worker_mcp(ctx))
    reply = call("record_map", hosts=[REDIS_PORT])
    assert "\nmap h1" in reply and not _names(reply) and RW.hosts(ctx.store.map)
    assert len(notices) == 1 and "disk I/O error" in notices[0]

    def deaf(note: str) -> None:
        raise OSError("coordinator log closed")
    ctx.on_notice = deaf
    assert _bare(call("record_map", hosts=[MEMCACHED_PORT]))


def test_the_sharing_of_a_test_account_which_names_no_service_gives_no_hint_and_no_status_line(tmp_path):
    ctx = _handler(tmp_path)
    notices: list[str] = []
    ctx.on_notice = notices.append
    call = text_caller(build_worker_mcp(ctx))
    said = [call("record_cred", cred="loot/qa1.pw", type="password", username="qa1", found_on="h1", test_account=True),
            call("record_cred", cred="loot/qa1.pw", common=True)]
    assert not any(s.startswith("REFUSED") or _names(s) for s in said), said
    assert notices == []


def test_what_a_session_holds_its_first_messages_material_included_is_hinted_to_none_of_its_parts(tmp_path, monkeypatch):
    """A part of a session whose first message inlined the spine and which opened a reference hands both on to its
    resume, which names neither; a fresh session of the row holds nothing, or what its first message carried."""
    d, rt = runtime_over(tmp_path)
    fast_guard(rt, monkeypatch)
    rt.skills = _corpus(tmp_path / "skills")
    made = capture_contexts(monkeypatch)
    port = {"host": "10.0.0.5", "ports": ["6379/tcp:redis", "11211/tcp:memcached"]}

    def run(sid: str, worker: str, *calls: tuple[str, dict], **kw) -> list[str]:
        seen: list[str] = []

        async def step(session, text):
            call = async_text_caller(build_worker_mcp(made[-1]))
            for tool, args in calls:
                seen.append(await call(tool, **args))
            await call("handback", summary="mapped")
            return end("handed back")
        serve(rt, lambda spec: ScriptedSession(step, session_id=sid))
        run_worker(rt, d, "handler", scope_item="10.0.0.5", worker_id=worker, **kw)
        return seen

    first, _, after = run("s-kept", "handler-k", ("record_map", {"hosts": [port]}),
                          ("skill_ref", {"skill": "internal-methodology", "name": "databases-redis"}),
                          ("record_map", {"hosts": [port]}), skill="internal-methodology")
    assert REDIS.call in first and SPINE.call not in first and _bare(after)
    (resumed,) = run("s-kept", "handler-k", ("record_map", {"hosts": [port]}), resume=Resume(session_id="s-kept", kind="continue"))
    assert _bare(resumed)
    (fresh,) = run("s-fresh", "handler-f", ("record_map", {"hosts": [port]}))
    assert REDIS.call in fresh and SPINE.call in fresh
    (given,) = run("s-given", "handler-g", ("record_map", {"hosts": [port]}), skill="internal-methodology",
                   skill_refs=["databases-redis"])
    assert _bare(given)
