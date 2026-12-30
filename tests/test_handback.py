"""The hand-back tool (`mcp/handback.py`): the schema each role is served, the limits that clip a summary and notes and
refuse a decision's text, the secret gate that refuses a text whole, and the wrap-up asks."""
import re
from typing import Any

import pytest
from fixtures.content import ROLES
from fixtures.ledger_seed import ret, seed, seeded_store, spawn
from fixtures.worker import _context, caller, refused_text, tool_text, tools_of, worker_ctx

from magi.mcp import registry
from magi.mcp.handback import CLIPPED, CUT_MARK, HARD_CUT, SHAPES, clip, takes
from magi.mcp.worker import build_worker_mcp
from magi.redaction import looks_like_secret
from magi.runtime.prompt import handback_ask, wrap_up
from magi.runtime.turnloop import GUARD_WRAPUP_PROMPT
from magi.state.views import viewed
from magi.state.views.spawn import stage_brief

HANDLER = {"summary", "notes", "coverage_verdict", "blocked_on", "choices", "waiting_for", "drafts_pending",
           "next_objective", "next_stop_condition", "next_facets", "next_skill", "next_refs", "next_cleanup",
           "guardrail_blocked", "next_needs_gui", "next_live"}
FIELDS = {"handler": HANDLER, "screen": {"summary", "notes"}, "scout": {"summary", "blocked_on", "blocked_host"},
          "cve": {"summary", "researched"}, **{role: {"summary"} for role in ("generator", "reviewer", "reporter")}}
KEY = "-----BEGIN OPENSSH PRIVATE KEY-----"        # a literal secret to every type that gates them


def _call(mcp, **args: Any) -> Any:
    return caller(mcp)("handback", **args)


def _schema(tmp_path, role: str) -> dict:
    return tools_of(build_worker_mcp(worker_ctx(tmp_path / f"schema-{role}", role)))["handback"].input_schema


def test_each_role_is_served_the_hand_back_of_its_own_shape(tmp_path):
    assert set(FIELDS) == registry.TOOLS["handback"].roles and {s.name for s in SHAPES["handler"]} == HANDLER
    for role, fields in FIELDS.items():
        schema = _schema(tmp_path, role)
        assert set(schema["properties"]) == fields and schema["required"] == ["summary"], role
    assert "handback" not in tools_of(build_worker_mcp(worker_ctx(tmp_path / "probe", "probe")))


def test_the_boolean_hand_back_fields_are_typed_booleans(tmp_path):
    props = _schema(tmp_path, "handler")["properties"]
    assert props["guardrail_blocked"]["type"] == "boolean" and props["next_needs_gui"]["type"] == "boolean"


@pytest.mark.parametrize(("role", "stray"), [
    ("scout", {"coverage_verdict": "clean"}), ("scout", {"notes": "x"}), ("reviewer", {"drafts_pending": ["a.md"]}),
    ("generator", {"next_objective": "go"}), ("cve", {"guardrail_blocked": True}),
    ("handler", {"chain_forward": True}), ("screen", {"next_objective": "go"}), ("screen", {"next_needs_gui": True}),
])
def test_a_field_outside_a_roles_schema_is_refused_and_records_nothing(tmp_path, role, stray):
    ctx = worker_ctx(tmp_path, role)
    seen: list = []
    ctx.on_handback = lambda w, r: seen.append(r)
    refused_text(_call(build_worker_mcp(ctx), summary="done", **stray))
    assert ctx.handbacks == [] and seen == []


def test_a_handler_hand_back_that_does_not_fit_its_types_is_refused(tmp_path):
    ctx = worker_ctx(tmp_path, "handler")
    mcp = build_worker_mcp(ctx)
    assert "guardrail_blocked" in refused_text(_call(mcp, summary="x", guardrail_blocked=["evidence/k.txt"]))
    assert "coverage_verdict" in refused_text(_call(mcp, summary="x", coverage_verdict="complete"))
    assert ctx.handbacks == []


def test_the_hand_back_a_role_makes_holds_exactly_its_fields(tmp_path):
    """A handler's record carries every field of its shape (an unset one at its neutral value); a helper's only its own."""
    ctx = worker_ctx(tmp_path, "handler")
    _call(build_worker_mcp(ctx), summary="mapped", notes="try the admin panel next")
    assert ctx.handbacks == [{"summary": "mapped", "notes": "try the admin panel next", "coverage_verdict": None,
                              "blocked_on": None, "choices": None, "waiting_for": None, "drafts_pending": [],
                              "next_objective": None, "next_stop_condition": None, "next_facets": [],
                              "next_skill": None, "next_refs": [],
                              "next_cleanup": [], "guardrail_blocked": False, "next_needs_gui": False,
                              "next_live": False}]
    _call(build_worker_mcp(ctx), summary="a lead", guardrail_blocked=True)
    assert ctx.handbacks[1]["guardrail_blocked"] is True
    for role, extra in (("screen", {"notes": "RDP open, logged in as svc"}), ("scout", {"blocked_on": None, "blocked_host": None}),
                        ("generator", {})):
        helper = worker_ctx(tmp_path / role, role)
        _call(build_worker_mcp(helper), summary="done", **extra)
        assert helper.handbacks == [{"summary": "done", **extra}]


def test_a_hand_back_blocked_on_a_prerequisite_states_no_verdict(tmp_path):
    """`blocked_on` replaces the coverage verdict: beside any verdict but n/a it is refused whole."""
    ctx = worker_ctx(tmp_path, "handler")
    mcp = build_worker_mcp(ctx)
    for verdict in ("clean", "exhausted_budget", "exhausted_transient"):
        text = refused_text(_call(mcp, summary="no vpn", blocked_on="VPN credentials", coverage_verdict=verdict))
        assert "blocked_on" in text and f"coverage_verdict={verdict}" in text
    assert ctx.handbacks == []
    _call(mcp, summary="no vpn", blocked_on="VPN credentials", coverage_verdict="n/a", next_objective="scan the VPN side")
    assert [(h["blocked_on"], h["coverage_verdict"], h["next_objective"]) for h in ctx.handbacks] == [
        ("VPN credentials", None, "scan the VPN side")]


def test_a_choice_with_a_blank_label_is_refused_by_the_tool_and_the_corrected_hand_back_is_taken(tmp_path):
    """O1: a blank label is refused at the call with its reason, and each label is kept on one line, so that no part
    of it reads as another decision of the block that tells the choice."""
    ctx = worker_ctx(tmp_path, "handler")
    mcp = build_worker_mcp(ctx)

    def back(label: str):
        return _call(mcp, summary="two ways", blocked_on="which way?", choices=[
            {"label": label, "effect": "go on"}, {"label": "leave the host", "effect": "set aside"}])
    text = refused_text(back(" \n "))
    assert "not blank" in text and "nothing was handed back" in text and ctx.handbacks == []
    back("work\n\nthe console")
    assert [[c["label"] for c in h["choices"]] for h in ctx.handbacks] == [["work the console", "leave the host"]]


@pytest.mark.parametrize("said", ["", "  ", "None", "none.", "N/A", "-", "None — all done", "N/A - complete",
                                  "None.\nTarget objectives complete"])
@pytest.mark.parametrize("field", ["next_objective", "next_stop_condition", "blocked_on"])
def test_a_next_stage_text_that_names_no_work_is_no_next_stage(tmp_path, field, said):
    ctx = worker_ctx(tmp_path, "handler")
    _call(build_worker_mcp(ctx), summary="done", **{field: said})
    assert ctx.handbacks[0][field] is None


@pytest.mark.parametrize("kept", ["None of the scans finished; rerun nmap", "- rerun nmap"])
@pytest.mark.parametrize("field", ["next_objective", "next_stop_condition", "blocked_on"])
def test_a_real_next_stage_text_that_merely_starts_like_a_sentinel_is_kept(tmp_path, field, kept):
    ctx = worker_ctx(tmp_path, "handler")
    _call(build_worker_mcp(ctx), summary="done", **{field: kept})
    assert ctx.handbacks[0][field] == kept


def test_a_handlers_drafts_pending_names_only_its_own_targets_finding_drafts(tmp_path):
    """`drafts_pending` is the target's review batch: any other file or target's draft refuses the call whole."""
    ctx = worker_ctx(tmp_path, "handler")                                           # target h1
    seed(ctx.store, "h2")
    for si, draft in (("h2", "findings/h2-y.md"), ("h2", "findings/h1-z.md"), ("h1", "findings/sqli.md")):
        ctx.store.apply({"kind": "finding.add", "title": draft, "severity": "low", "draft": draft, "artifact": draft,
                         "scope_item": si})
    mcp = build_worker_mcp(ctx)
    for bad in ("findings/h2-y.md", "/workspace/findings/h1-z.md", "findings/h2-new.md", "handlers/h1-notes.md",
                "../findings/h1-x.md"):
        assert bad in refused_text(_call(mcp, summary="drafted", drafts_pending=["findings/h1-x.md", bad]))
    assert ctx.handbacks == []
    mine = ["findings/h1-x.md", "/workspace/findings/h1-w.md", "./findings/sqli.md"]
    _call(mcp, summary="drafted", drafts_pending=mine)
    assert [h["drafts_pending"] for h in ctx.handbacks] == [mine]


def _limits(role: str) -> dict[str, int]:
    return {s.name: s.limit for s in SHAPES[role] if s.limit}


def test_an_over_limit_hand_back_is_refused_whole_and_the_corrected_call_records_it(tmp_path):
    """The refusal names each decision's text over its limit, with the characters to cut to reach 90 % of the limit,
    and no summary or notes, which are clipped instead."""
    ctx = worker_ctx(tmp_path, "handler")
    seen: list = []
    ctx.on_handback = lambda w, r: seen.append((w, r))
    mcp = build_worker_mcp(ctx)
    limits = _limits("handler")
    text = refused_text(_call(mcp, **{f: "x" * (n + 7) for f, n in limits.items()}))
    for field, limit in limits.items():
        assert ((f"{field} is {limit + 7} characters; the limit is {limit} — cut at least "
                 f"{limit + 7 - limit * 9 // 10} characters") in text) is (field not in ("summary", "notes"))
    assert ctx.handbacks == [] and seen == []
    fits = {f: ("line\n" * n)[:n] for f, n in limits.items()}
    _call(mcp, **fits)
    assert [{k: h[k] for k in fits} for h in ctx.handbacks] == [fits] and seen == [("w1", ctx.handbacks[0])]


def test_a_length_refusal_names_the_longest_paragraphs_by_number_and_length_and_quotes_none(tmp_path):
    """The refusal is made before the secret gate reads the text, so it says where the length is and quotes nothing."""
    mcp = build_worker_mcp(worker_ctx(tmp_path, "handler"))
    stage = "\n\n".join(("short", "Large block " + "y" * 3000, "small", "Middle block " + "z" * 1500))
    text = refused_text(_call(mcp, summary="ok", next_objective=stage))
    assert f"next_objective is {len(stage)} characters" in text
    assert "paragraphs: 2 (3012 characters), 4 (1513 characters)" in text
    assert not [w for w in ("short", "Large", "small", "Middle", "yyy", "zzz") if w in text]


@pytest.mark.parametrize(("limit", "text", "kept", "hard"), [
    (40, "a" * 15 + "\n" + "b" * 40, "a" * 15 + CLIPPED, False),        # the line break exactly at the room's end
    (40, "a" * 14 + "\n" + "b" * 40, "a" * 14 + CLIPPED, False),
    (40, "a" * 16 + "\n" + "b" * 40, "a" * 14 + HARD_CUT, True),        # past the room: no line break fits
    (30, "x" * 50, "xxxx" + HARD_CUT, True),
    (27, "x" * 50, "x" + HARD_CUT, True),
    (26, "x" * 50, "x" * 25 + CUT_MARK, True),                          # no room for the notice and text: compact
    (10, "x" * 50, "x" * 9 + CUT_MARK, True),
    (1, "x\ny", CUT_MARK, True)])
def test_a_clipped_text_fits_its_limit_whatever_the_limit(limit, text, kept, hard):
    """`clip` cuts at the last line break that leaves room for the marker, else mid-line with a notice; a limit too
    small for the notice gets the compact marker."""
    out, n, was_hard = clip(text, limit)
    assert (out, was_hard) == (kept, hard) and len(out) <= limit
    assert n == len(text) - len(out.removesuffix(CLIPPED).removesuffix(HARD_CUT).removesuffix(CUT_MARK))


@pytest.mark.parametrize(("role", "field"), [("handler", "summary"), ("handler", "notes"), ("cve", "summary"),
                                             ("reviewer", "summary"), ("screen", "notes")])
def test_a_summary_or_notes_over_its_limit_is_clipped_at_a_line_break_and_recorded_at_the_first_call(
        tmp_path, role, field):
    """This clip is no wrap-up's cut, so `wrapup_cut` stays empty."""
    limit = _limits(role)[field]
    ctx = worker_ctx(tmp_path, role)
    notices: list[str] = []
    ctx.on_notice = notices.append
    mcp = build_worker_mcp(ctx)
    long = "".join(f"line {i:05d} of the text\n" for i in range(limit // 10))          # 23 characters a line
    args = {"summary": "ok", field: long}
    result = tool_text(_call(mcp, **args))
    assert len(ctx.handbacks) == 1 and ctx.wrapup_cut == set()
    kept = ctx.handbacks[0][field]
    assert len(kept) <= limit and kept.endswith("\n[clipped by the harness]")
    body = kept.removesuffix("\n[clipped by the harness]")
    assert long.startswith(body + "\n") and len(body) > limit - 50
    assert f"{len(long) - len(body)} characters cut" in result and "hand-back recorded" in result
    assert notices and field in notices[0]


def test_the_next_sessions_brief_and_the_planners_lens_say_a_clipped_summary_was_clipped(tmp_path):
    st = seeded_store(tmp_path, ("h1",))
    spawn(st, "h1", worker_id="worker:w1")
    ctx = _context("w1", "handler", "h1", st)
    long = "".join(f"line {i:05d} of the text\n" for i in range(400))
    tool_text(_call(build_worker_mcp(ctx), summary=long, notes=long))
    ret(st, "h1", summary=ctx.handbacks[0]["summary"], notes=ctx.handbacks[0]["notes"])
    for brief in (stage_brief(*st.snapshot(), "h1")[0], viewed(st, "spawn-brief", "h1")):
        said, notes = brief.split("last return: ")[1].split("notes the last hand-back left")
        assert said.count("[clipped by the harness]") == 1 and notes.count("[clipped by the harness]") == 1


@pytest.mark.parametrize("field", ["blocked_on", "next_objective", "next_stop_condition"])
def test_a_decisions_text_over_its_limit_stays_refused_however_often(tmp_path, field):
    """A prerequisite or a next stage is never clipped: a condition at its end would be lost."""
    ctx = worker_ctx(tmp_path, "handler")
    mcp = build_worker_mcp(ctx)
    args = {"summary": "ok", field: "a line of the stage\n" * (_limits("handler")[field] // 10)}
    for _ in range(4):
        text = refused_text(_call(mcp, **args))
        assert f"{field} is" in text and "clipped" not in text
    assert ctx.handbacks == []


def test_a_wrap_up_turn_cuts_every_slot_at_its_limit_and_records_their_names(tmp_path):
    """Inside a wrap-up turn a text's length is no reason to refuse the hand-back."""
    from magi.mcp.handback import HANDLER_SUMMARY_MAX, NOTES_MAX, STAGE_MAX
    ctx = worker_ctx(tmp_path, "handler")
    ctx.wrapping_up = True
    result = tool_text(_call(build_worker_mcp(ctx), summary="s" * (HANDLER_SUMMARY_MAX + 50),
                             notes="n" * (NOTES_MAX + 50), next_objective="o" * (STAGE_MAX + 50)))
    assert ctx.wrapup_cut == {"summary", "notes", "next_objective"}
    assert len(ctx.handbacks) == 1 and "hand-back recorded" in result
    assert all(field in result for field in ("summary", "notes", "next_objective"))
    rec = ctx.handbacks[0]
    assert len(rec["summary"]) <= HANDLER_SUMMARY_MAX and len(rec["notes"]) <= NOTES_MAX
    assert len(rec["next_objective"]) <= STAGE_MAX


@pytest.mark.parametrize("field", ["summary", "next_objective"])
def test_a_wrap_up_clip_gates_a_secret_past_the_limit_whole(tmp_path, field):
    """In a wrap-up turn too the secret gate reads the whole text before the cut."""
    ctx = worker_ctx(tmp_path, "handler", type_="client", mode="supervised")
    ctx.wrapping_up = True
    text = "a" * (_limits("handler")[field] + 50) + "\n" + KEY
    refused = refused_text(_call(build_worker_mcp(ctx), **{"summary": "ok", field: text}))
    assert f"handback.{field} looks like a literal secret" in refused
    assert ctx.handbacks == [] and ctx.wrapup_cut == set()


def test_a_refused_wrap_up_hand_back_keeps_no_cut_slots_for_the_return(tmp_path):
    from magi.mcp.handback import HANDLER_SUMMARY_MAX
    ctx = worker_ctx(tmp_path, "handler")
    ctx.wrapping_up = True
    mcp = build_worker_mcp(ctx)
    refused_text(_call(mcp, summary="s" * (HANDLER_SUMMARY_MAX + 50), blocked_on="VPN", coverage_verdict="clean"))
    assert ctx.handbacks == [] and ctx.wrapup_cut == set()
    _call(mcp, summary="done")
    assert len(ctx.handbacks) == 1 and ctx.wrapup_cut == set()


@pytest.mark.parametrize(("field", "breaks"), [("summary", False), ("notes", False), ("notes", True)])
def test_a_clip_never_takes_a_secret_the_gate_refuses_into_a_hand_back(tmp_path, field, breaks):
    """The secret gate reads a text before it is clipped, since it might not match the prefix of a key cut at the clip
    point, and a key on a dropped line refuses the call too."""
    ctx = worker_ctx(tmp_path, "handler", type_="client", mode="supervised")
    mcp = build_worker_mcp(ctx)
    limit = _limits("handler")[field]
    head = "word " * ((limit - 40) // 5)
    text = head + ("\n" if breaks else "") + KEY + "\n" + "tail " * 400
    assert looks_like_secret(text) and not looks_like_secret(clip(text, limit)[0])
    assert f"handback.{field} looks like a literal secret" in refused_text(_call(mcp, **{"summary": "ok", field: text}))
    assert ctx.handbacks == []


@pytest.mark.parametrize(("role", "field"), [("scout", "blocked_on"), ("handler", "blocked_on"),
                                             ("handler", "next_objective"), ("handler", "next_stop_condition")])
def test_a_role_is_held_to_the_limit_of_each_decisions_text_it_has(tmp_path, role, field):
    limit = _limits(role)[field]
    ctx = worker_ctx(tmp_path, role)
    mcp = build_worker_mcp(ctx)
    args = {"summary": "ok", field: "x" * (limit + 1)}
    assert f"{field} is {limit + 1} characters; the limit is {limit}" in refused_text(_call(mcp, **args))
    assert ctx.handbacks == []
    args[field] = "x" * limit
    _call(mcp, **args)
    assert len(ctx.handbacks) == 1


@pytest.mark.parametrize("field", ["summary", "notes", "next_objective", "next_stop_condition", "blocked_on"])
def test_a_secret_gated_type_refuses_a_literal_secret_in_any_hand_back_text_and_the_corrected_call_records_it(tmp_path, field):
    ctx = worker_ctx(tmp_path, "handler", type_="client", mode="supervised")
    mcp = build_worker_mcp(ctx)
    assert ctx.store.secret_gated()
    text = refused_text(_call(mcp, **{"summary": "ok", field: KEY}))
    assert f"handback.{field} looks like a literal secret" in text
    assert ctx.handbacks == []
    _call(mcp, **{"summary": "ok", field: "the key is evidence/id_rsa"})            # a reference passes
    assert [h[field] for h in ctx.handbacks] == ["the key is evidence/id_rsa"]


@pytest.mark.security
def test_c2_a_hand_back_may_name_its_own_target_whose_name_reads_as_a_secret_and_no_secret_beside_it(tmp_path):
    """C2: on a client a handler's texts may name its own target though the name reads as a secret, clipped or not; a
    secret beside the name, or glued to it, is refused at the call."""
    host, nt = "a1f3c9d27b5e84f0692ad13c7be850f4.lambda-url.us-east-1.on.aws", "31d6cfe0d16ae931b73c59d7e0c089c0"
    st = seeded_store(tmp_path, (host,), type_="client", mode="supervised")
    spawn(st, host, worker_id="worker:w1")
    ctx = _context("w1", "handler", host, st)
    mcp = build_worker_mcp(ctx)
    for text in (f"{host} nt {nt}", f"https://admin:{nt}@{host}/", f"https://{host}/?token={nt}", f"{nt}.{host}"):
        for field in ("summary", "notes", "blocked_on"):
            assert f"handback.{field} looks like a literal secret" in refused_text(
                _call(mcp, **{"summary": "ok", field: text}))
    assert ctx.handbacks == []
    long = f"https://{host}/login answers\n" + "word " * _limits("handler")["notes"]
    tool_text(_call(mcp, summary=f"mapped {host}", notes=long))
    ctx.wrapping_up = True
    tool_text(_call(mcp, summary=f"mapped {host}", notes=long, next_objective=f"test the login of {host.upper()}"))
    assert [h["summary"] for h in ctx.handbacks] == [f"mapped {host}"] * 2 and host in ctx.handbacks[0]["notes"]
    ret(st, host, summary=ctx.handbacks[0]["summary"], notes=ctx.handbacks[0]["notes"])
    # its pod files start with that name; what follows it in a file's name is read
    spawn(st, host, worker_id="worker:w2")
    mcp = build_worker_mcp(ctx := _context("w2", "handler", host, st))
    for text in (f"findings/{host}-Xk9vQ2mPz8LrT4wN7bYcQw8e3Rt5Yu7Io9Pa.md", f"{nt}-{host}-draft.md", f"{host}-check.md nt {nt}"):
        assert "handback.notes looks like a literal secret" in refused_text(_call(mcp, summary="ok", notes=text))
    named = {"summary": f"see findings/{host}-draft.md", "notes": f"evidence/{host}-check.md."}
    tool_text(_call(mcp, **named))
    ret(st, host, **{k: ctx.handbacks[0][k] for k in named})


def test_a_screen_helpers_notes_follow_the_secret_gate_too(tmp_path):
    ctx = worker_ctx(tmp_path, "screen", type_="bugbounty", mode="supervised")
    assert "literal secret" in refused_text(_call(build_worker_mcp(ctx), summary="ok", notes=KEY))
    assert ctx.handbacks == []


def test_what_a_scout_is_blocked_on_follows_the_secret_gate_too(tmp_path):
    """A scout's `blocked_on` reaches the operator or its handler, so the secret gate reads it too."""
    ctx = worker_ctx(tmp_path, "scout", type_="client", mode="supervised")
    mcp = build_worker_mcp(ctx)
    assert "handback.blocked_on looks like a literal secret" in refused_text(_call(mcp, summary="ok", blocked_on=KEY))
    assert ctx.handbacks == []
    _call(mcp, summary="ok", blocked_on="a WAF block page on every request")
    assert ctx.handbacks == [{"summary": "ok", "blocked_on": "a WAF block page on every request", "blocked_host": None}]


def test_a_scout_names_the_host_that_blocks_it_as_the_list_holds_it_beside_the_sign_it_saw(tmp_path):
    """The host is the row's own or one the map holds, in any spelling; another name, which would close nothing real,
    and a host with no sign are refused."""
    ctx = worker_ctx(tmp_path, "scout")
    ctx.store.apply({"kind": "map.upsert_host", "host": "www.acme.test"}, actor="coordinator")
    mcp = build_worker_mcp(ctx)
    for stray in ("wwww.acme.test", "*.acme.test", "the shop"):
        assert "blocked_host names one host" in refused_text(_call(mcp, summary="x", blocked_on="403", blocked_host=stray))
    assert "blocked_on" in refused_text(_call(mcp, summary="x", blocked_host="www.acme.test"))
    assert ctx.handbacks == []
    for named, host in (("https://WWW.acme.test:8443/", "www.acme.test"), ("h1", "h1")):
        _call(mcp, summary="x", blocked_on="403", blocked_host=named)
        assert ctx.handbacks[-1]["blocked_host"] == host


@pytest.mark.parametrize("role", sorted(FIELDS))
def test_a_wrap_up_ask_names_only_fields_the_roles_hand_back_takes(role):
    ask = handback_ask(role)
    named = set(re.findall(r"`(\w+)`", ask))
    stage = {"next_objective", "next_stop_condition"}
    assert named <= FIELDS[role] and "summary" in named
    assert ("notes" in named) is takes(role, "notes")
    if takes(role, "next_objective"):
        assert stage <= named
    else:
        assert not stage & named
    text = wrap_up(GUARD_WRAPUP_PROMPT, role, why="REASON")
    assert ask in text and "{" not in text


def test_a_role_prompt_names_only_the_hand_back_fields_its_role_takes():
    every = set().union(*FIELDS.values())
    for role, fields in FIELDS.items():
        named = set(re.findall(r"`(\w+)`", (ROLES / f"{role}.md").read_text()))
        assert (named & every) <= fields, (role, sorted((named & every) - fields))


def test_a_served_tools_description_has_no_leading_indentation_on_its_lines(tmp_path):
    served = tools_of(build_worker_mcp(worker_ctx(tmp_path, "handler")))
    assert served
    for name, tool in served.items():
        lines = (tool.description or "").splitlines()
        assert all(line == line.lstrip() for line in lines), name


def test_a_hand_backs_reply_says_why_its_stated_verdict_is_not_carried_as_its_return_will_record_it(tmp_path):
    """The reply applies the admission of the return the hand-back becomes (`fold/handlers.py::uncarried`)."""
    idle = worker_ctx(tmp_path / "idle", "handler")
    said = tool_text(_call(build_worker_mcp(idle), summary="mapped", coverage_verdict="clean"))
    assert "coverage_verdict=clean is recorded and not carried: no work observed" in said
    worked = worker_ctx(tmp_path / "worked", "handler")
    worked.budget.worked(registry.TOOLS["exec"], {"command": "ls"})
    said = tool_text(_call(build_worker_mcp(worked), summary="mapped", coverage_verdict="clean"))
    assert "not carried" not in said and said.startswith("hand-back recorded")
