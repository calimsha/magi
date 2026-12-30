"""The reviewer's verdict tools in process: the revise cap, the files and rows a verdict names, the secret gate on its
text, severity, the claim check, and the duplicate a verdict may name."""
import pytest
from fixtures.ledger_seed import finding_event, seed
from fixtures.pod import MemoryPod
from fixtures.worker import caller, mcp_over, refused_text, scope_ctx, tool_text, tools_of, worker_ctx

from magi.redaction import looks_like_secret
from magi.state import findings
from magi.state.fold.coverage import row_key
from magi.state.fold.findings import REVIEW_NOTE_MAX
from magi.state.modes import MODES


def test_a_revise_past_the_cap_is_refused_by_the_verdict_tool_before_the_file_or_the_coordinator_sees_it(tmp_path):
    ctx = scope_ctx(tmp_path, role="reviewer")
    for draft in ("findings/capped.md", "findings/fresh.md"):
        ctx.store.apply({"kind": "finding.add", "title": draft, "severity": "low", "draft": draft, "artifact": draft})
    for _ in range(MODES[ctx.store.state["engagement"]["mode"]].revise_rounds):
        ctx.store.apply({"kind": "finding.review", "id": "F-001", "verdict": "revise", "note": "gap"})
    pod = MemoryPod({"/workspace/findings/capped.md": "# capped\n", "/workspace/findings/fresh.md": "# fresh\n"})
    seen: list = []
    ctx.on_verdict = lambda w, rec: seen.append(rec["verdict"])
    ctx.reviews = frozenset({"findings/capped.md", "findings/fresh.md"})
    call = caller(mcp_over(ctx, pod))

    def verdict(file, v):
        return call("verdict", file=file, verdict=v, reasoning="r")

    refused_text(verdict("/workspace/findings/capped.md", "revise"))
    assert pod.files["/workspace/findings/capped.md"] == "# capped\n" and seen == []
    verdict("findings/capped.md", "accept")
    verdict("findings/fresh.md", "revise")
    assert seen == ["accept", "revise"]


def test_a_verdict_names_only_a_file_of_its_review_and_any_spelling_of_one_is_that_file(tmp_path):
    """A file outside the review is refused before the pod is touched; another spelling of an assigned file is
    reported under its one path. No verdict writes a file."""
    ctx = worker_ctx(tmp_path, "reviewer")
    ctx.reviews = frozenset({"findings/h1-x.md", "analysis.md"})
    files = {"/workspace/findings/h1-x.md": "# x\n", "/workspace/analysis.md": "# a\n", "/workspace/findings/analysis.md": "decoy"}
    pod = MemoryPod(files)
    seen: list = []
    ctx.on_verdict = lambda w, rec: seen.append(rec["file"])
    call = caller(mcp_over(ctx, pod))
    for bad in ("findings/analysis.md", "h1-x.md", "/findings/h1-x.md", "../workspace/analysis.md", "/etc/passwd", ""):
        assert "findings/h1-x.md" in refused_text(call("verdict", file=bad, verdict="accept", reasoning="r"))
    assert pod.files == files and seen == []
    for spelling in ("./findings/h1-x.md", "/workspace//analysis.md", "findings/../analysis.md"):
        tool_text(call("verdict", file=spelling, verdict="accept", reasoning="r"))
    assert seen == ["/workspace/findings/h1-x.md", "/workspace/analysis.md", "/workspace/analysis.md"]
    assert pod.files == files


def test_a_secret_gated_types_verdict_refuses_a_literal_secret_in_its_reasoning_before_anything_is_written(tmp_path):
    """The ledger note keeps the first REVIEW_NOTE_MAX characters of the reasoning, so those are checked on their own
    too: a cut can lose the label that marks a hex run as a digest."""
    ctx = worker_ctx(tmp_path, "reviewer", type_="client", mode="supervised")
    ctx.reviews = frozenset({"findings/h1-x.md"})
    pod = MemoryPod({"/workspace/findings/h1-x.md": "# x\n"})
    seen: list = []
    ctx.on_verdict = lambda w, rec: seen.append(rec["reasoning"])
    call = caller(mcp_over(ctx, pod))
    secret = "reproduced with the token " + "3f" * 32
    cut = f"{secret} {'and the response came back the same ' * 8}(the sha256 of the response body)"
    assert looks_like_secret(cut) is None and looks_like_secret(cut[:REVIEW_NOTE_MAX])
    for args in ({"reasoning": secret}, {"reasoning": "ok", "cross_note": secret}, {"reasoning": cut}):
        assert "literal secret" in refused_text(call("verdict", file="findings/h1-x.md", verdict="accept", **args))
    assert pod.files["/workspace/findings/h1-x.md"] == "# x\n" and seen == []
    tool_text(call("verdict", file="findings/h1-x.md", verdict="accept", reasoning="reproduced: evidence/h1-x.txt"))
    assert seen == ["reproduced: evidence/h1-x.txt"]


def test_a_secret_gated_types_row_verdict_refuses_a_literal_secret_in_its_reasoning_or_cross_note(tmp_path):
    ctx = worker_ctx(tmp_path, "reviewer", type_="client", mode="supervised")
    ctx.reviews = frozenset({row_key("h1")})
    seen: list = []
    ctx.on_verdict = lambda w, rec: seen.append(rec["reasoning"])
    call = caller(mcp_over(ctx, MemoryPod({})))
    secret = "the login worked with the token " + "3f" * 32
    for args in ({"reasoning": secret}, {"reasoning": "ok", "cross_note": secret}):
        assert "literal secret" in refused_text(call("verdict", row="h1", verdict="accept", **args))
    assert seen == []
    tool_text(call("verdict", row="h1", verdict="accept", reasoning="the brief shows the login and its denial"))
    assert seen == ["the brief shows the login and its denial"]


@pytest.mark.security
def test_c2_a_verdict_may_name_a_target_whose_name_reads_as_a_secret_and_no_secret_beside_it(tmp_path):
    """C2: a cloud host name reads as a high-entropy token and still reaches the coordinator; a secret beside it is
    refused."""
    host = "k8s-default-ingress-3f2a9c1b7d-1284390217.eu-west-1.elb.amazonaws.com"
    ctx = worker_ctx(tmp_path, "reviewer", type_="client", mode="supervised")
    seed(ctx.store, host)
    ctx.reviews = frozenset({"findings/h1-x.md", row_key(host)})
    seen: list = []
    ctx.on_verdict = lambda w, rec: seen.append((rec["reasoning"], rec["cross_note"]))
    call = caller(mcp_over(ctx, MemoryPod({"/workspace/findings/h1-x.md": "# x\n"})))
    named = {"reasoning": f"reproduced on https://{host}/login", "cross_note": f"{host} answers the same"}
    beside = f"reproduced on {host} with the token " + "3f" * 32
    for on in ({"file": "findings/h1-x.md"}, {"row": host}):
        for args in ({"reasoning": beside}, {"reasoning": "ok", "cross_note": beside}):
            assert "literal secret" in refused_text(call("verdict", verdict="accept", **on, **args))
        assert seen == []
        tool_text(call("verdict", verdict="accept", **on, **named))
        assert seen == [(named["reasoning"], named["cross_note"])]
        seen.clear()


def test_a_row_verdict_names_a_row_of_its_review_takes_accept_or_reject_and_no_severity(tmp_path):
    """The checks run in this order: the row, the verdict, then severity and duplicate."""
    ctx = worker_ctx(tmp_path, "reviewer")
    ctx.reviews = frozenset({row_key("h1")})
    seen: list = []
    ctx.on_verdict = lambda w, rec: seen.append((rec["row"], rec["verdict"]))
    call = caller(mcp_over(ctx, MemoryPod({})))
    events = len(ctx.store.log.events())
    for args, said in (({"row": "h2", "verdict": "revise", "severity": "high"}, "h1"),          # the row it names
                       ({"row": "h1", "verdict": "revise", "severity": "high"}, "accept|reject"),
                       ({"row": "h1", "verdict": "accept", "severity": "high"}, "severity"),
                       ({"row": "h1", "verdict": "accept", "duplicate_of": "F-001"}, "duplicate_of")):
        assert said in refused_text(call("verdict", reasoning="r", **args)), args
    assert seen == [] and len(ctx.store.log.events()) == events
    tool_text(call("verdict", row="h1", verdict="accept", reasoning="the brief shows the login and its denial"))
    assert seen == [("h1", "accept")]


def test_a_verdicts_severity_rates_only_a_finding_drafts_accept_and_never_past_the_proof_floor(tmp_path):
    """At or above the proof floor, a severity needs a checked proof."""
    ctx = worker_ctx(tmp_path, "reviewer", type_="client", mode="supervised")
    ctx.proof_floor = "high"
    pointer = {"kind": "evidence_file", "ref": "evidence/h1-y.txt", "marker": "uid=0(root)"}
    for name, proof in (("x", {}), ("y", {"proof": pointer})):
        ctx.store.apply({"kind": "finding.add", "title": name, "severity": "low", "draft": f"findings/h1-{name}.md",
                         "artifact": f"evidence/h1-{name}.txt", "scope_item": "h1", **proof})
    ctx.store.apply({"kind": "finding.proof", "draft": "findings/h1-y.md", "proof": pointer, "state": "checked",
                     "digest": "ab" * 32, "grade": "reached"})
    ctx.reviews = frozenset({"findings/h1-x.md", "findings/h1-y.md", "report.md"})
    files = {"/workspace/findings/h1-x.md": "# x\n", "/workspace/findings/h1-y.md": "# y\n", "/workspace/report.md": "# r\n"}
    pod = MemoryPod(files)
    seen: list = []
    ctx.on_verdict = lambda w, rec: seen.append((rec["file"], rec["severity"]))
    mcp = mcp_over(ctx, pod)
    call = caller(mcp)
    offered = tools_of(mcp)["verdict"].input_schema
    assert offered["properties"]["severity"]["enum"] == ["critical", "high", "medium", "low", "info"]
    assert "severity" not in offered["required"]
    for file, verdict, severity, why in (("findings/h1-x.md", "revise", "medium", "only on an accept"),
                                         ("findings/h1-x.md", "reject", "info", "only on an accept"),
                                         ("report.md", "accept", "medium", "finding draft"),
                                         ("findings/h1-x.md", "accept", "high", "proof floor"),
                                         ("findings/h1-x.md", "accept", "urgent", "severity")):
        assert why in refused_text(call("verdict", file=file, verdict=verdict, reasoning="r", severity=severity))
    assert pod.files == files and seen == []
    tool_text(call("verdict", file="findings/h1-x.md", verdict="accept", reasoning="pre-auth", severity="medium"))
    tool_text(call("verdict", file="findings/h1-y.md", verdict="accept", reasoning="pre-auth", severity="critical",
                   claim="supported"))
    assert seen == [("/workspace/findings/h1-x.md", "medium"), ("/workspace/findings/h1-y.md", "critical")]
    assert pod.files["/workspace/findings/h1-x.md"] == "# x\n"


def _claim_ledger(tmp_path):
    """(context, call, pod, verdicts seen): F-001 has a checked proof graded `effect`, F-002 a claimed one, F-003
    none. Verdicts are recorded as the coordinator records them."""
    ctx = worker_ctx(tmp_path, "reviewer", type_="client", mode="supervised")
    pointer = {"kind": "evidence_file", "ref": "evidence/h1-a.txt", "marker": "uid=0(root)", "shows": "effect",
               "before": "20261101-000000-abc000", "observed": "the write was read back as root"}
    for name, proof in (("a", pointer), ("b", {**pointer, "ref": "evidence/h1-b.txt"}), ("c", None)):
        ctx.store.apply({"kind": "finding.add", "title": name, "severity": "low", "draft": f"findings/h1-{name}.md",
                         "artifact": f"evidence/h1-{name}.txt", "scope_item": "h1", **({"proof": proof} if proof else {})})
    ctx.store.apply({"kind": "finding.proof", "draft": "findings/h1-a.md", "proof": pointer, "state": "checked",
                     "digest": "ab" * 32, "grade": "effect"})
    ctx.reviews = frozenset({"findings/h1-a.md", "findings/h1-b.md", "findings/h1-c.md", "report.md"})
    pod = MemoryPod({f"/workspace/findings/h1-{n}.md": f"# {n}\n" for n in "abc"} | {"/workspace/report.md": "# r\n"})
    seen: list = []

    def on_verdict(_worker, rec):
        seen.append(rec)
        fid = {"findings/h1-a.md": "F-001", "findings/h1-b.md": "F-002", "findings/h1-c.md": "F-003"}[
            rec["file"].removeprefix("/workspace/")]
        ctx.store.apply({"kind": "finding.review", "id": fid, "verdict": rec["verdict"], "reviewer": "opus",
                         **{k: rec[k] for k in ("claim", "shown", "observed") if k in rec}})
    ctx.on_verdict = on_verdict
    return ctx, caller(mcp_over(ctx, pod)), pod, seen


def test_an_accept_of_a_checked_proof_needs_the_claim_check_and_the_review_records_it(tmp_path):
    """`overstated` with a lower `shown` lowers the proof's grade and replaces its sentence."""
    ctx, call, pod, seen = _claim_ledger(tmp_path)
    text = refused_text(call("verdict", file="findings/h1-a.md", verdict="accept", reasoning="r"))
    assert "claim" in text and "observed" in text and "evidence/h1-a.txt" in text
    assert "/jobs/20261101-000000-abc000.out and .err" in text
    assert seen == [] and "## Review" not in pod.files["/workspace/findings/h1-a.md"]
    tool_text(call("verdict", file="findings/h1-c.md", verdict="accept", reasoning="no proof needs no claim"))
    tool_text(call("verdict", file="findings/h1-a.md", verdict="accept", reasoning="r", claim="supported"))
    f = ctx.store.state["findings"][0]
    assert findings.claim_reviewed(f) == "supported" and findings.proof_grade(f) == "effect"
    assert f["proof"]["reviewed"]["by"] == "opus"
    tool_text(call("verdict", file="findings/h1-a.md", verdict="accept", reasoning="r", claim="overstated",
                   shown="reached", observed="The endpoint answered; the write was never read back."))
    f = ctx.store.state["findings"][0]
    assert findings.proof_grade(f) == "reached" and findings.claim_reviewed(f) == "overstated"
    assert findings.observed(f) == "The endpoint answered; the write was never read back."
    assert not findings.demonstrated(f)


def test_a_claim_check_is_refused_where_it_cannot_ride_and_when_it_raises_the_grade(tmp_path):
    ctx, call, _pod, seen = _claim_ledger(tmp_path)
    ctx.store.apply({"kind": "finding.review", "id": "F-001", "verdict": "accept", "reviewer": "opus", "claim": "overstated",
                     "shown": "accepted", "observed": "The request was taken, nothing was read back."})
    sentence = "The request was taken, nothing read back."
    for args, why in (
            ({"file": "findings/h1-a.md", "verdict": "accept", "claim": "overstated"}, "needs `shown`"),
            ({"file": "findings/h1-a.md", "verdict": "accept", "claim": "overstated", "shown": "accepted"}, "needs `shown`"),
            ({"file": "findings/h1-a.md", "verdict": "accept", "claim": "overstated", "shown": "effect", "observed": sentence},
             "above the proof's grade accepted"),
            ({"file": "findings/h1-a.md", "verdict": "accept", "claim": "overstated", "shown": "reached", "observed": "short"},
             "10 to 300"),
            ({"file": "findings/h1-a.md", "verdict": "accept", "claim": "overstated", "shown": "reached", "observed": "x" * 301},
             "10 to 300"),
            ({"file": "findings/h1-a.md", "verdict": "accept", "claim": "overstated", "shown": "reached",
              "observed": "Job 20261101-000001-abc001 shows only that the endpoint answered."},
             "observed: it holds job id 20261101-000001-abc001"),
            ({"file": "findings/h1-a.md", "verdict": "accept", "claim": "unsupported"}, "claim must be"),
            ({"file": "findings/h1-a.md", "verdict": "accept", "claim": "supported", "shown": "reached"}, "names no shown"),
            ({"file": "findings/h1-a.md", "verdict": "revise", "claim": "supported"}, "rides the accept"),
            ({"file": "findings/h1-a.md", "verdict": "reject", "claim": "overstated", "shown": "reached", "observed": sentence},
             "rides the accept"),
            ({"file": "report.md", "verdict": "accept", "claim": "supported"}, "rides the accept"),
            ({"file": "findings/h1-b.md", "verdict": "accept", "claim": "supported"}, "not checked"),
            ({"file": "findings/h1-c.md", "verdict": "accept", "claim": "supported"}, "not checked")):
        assert why in refused_text(call("verdict", reasoning="r", **args)), args
    assert seen == []


@pytest.mark.parametrize(("observed", "why"), [
    ("Job 20261101-000001-abc001 shows only that the endpoint answered.",
     "observed: it holds job id 20261101-000001-abc001"),
    ("The endpoint echoed the token " + "3f" * 32 + " back.", "observed looks like a literal secret"),
], ids=["internal-name", "literal-secret"])
def test_a_corrected_observed_sentence_that_holds_an_internal_name_or_a_literal_secret_is_refused_before_anything_is_written(
        tmp_path, observed, why):
    """A client's report prints the corrected `observed` sentence as recorded."""
    ctx, call, pod, seen = _claim_ledger(tmp_path)
    overstated = {"file": "findings/h1-a.md", "verdict": "accept", "reasoning": "r", "claim": "overstated",
                  "shown": "reached"}
    assert why in refused_text(call("verdict", **overstated, observed=observed))
    assert seen == [] and "## Review" not in pod.files["/workspace/findings/h1-a.md"]
    tool_text(call("verdict", **overstated, observed="The endpoint answered; the write was never read back."))
    assert findings.observed(ctx.store.state["findings"][0]) == "The endpoint answered; the write was never read back."


def test_a_row_verdict_takes_no_claim_check(tmp_path):
    ctx = worker_ctx(tmp_path, "reviewer", type_="client", mode="supervised")
    ctx.reviews = frozenset({row_key("h1")})
    call = caller(mcp_over(ctx, MemoryPod({})))
    assert "claim check" in refused_text(call("verdict", row="h1", verdict="accept", reasoning="r", claim="supported"))


def test_a_verdict_detaches_only_an_instance_and_names_only_a_duplicate_the_ledger_would_fold(tmp_path):
    ctx = worker_ctx(tmp_path, "reviewer")
    st = ctx.store
    seed(st, "h2")
    for name, si, root in (("a", "h1", "rce-upload"), ("b", "h1", "rce-upload"), ("c", "h1", "upload-rce"),
                           ("d", "h2", "rce-upload")):
        st.apply(finding_event(si, name, root, "low"))
    files = {f"/workspace/findings/h1-{n}.md": f"# {n}\n" for n in "abc"} | {"/workspace/report.md": "# r\n"}
    pod = MemoryPod(dict(files))
    seen: list = []
    ctx.on_verdict = lambda w, rec: seen.append((rec["file"], rec["verdict"], rec["duplicate_of"]))
    ctx.reviews = frozenset({"findings/h1-a.md", "findings/h1-b.md", "findings/h1-c.md", "report.md"})
    call = caller(mcp_over(ctx, pod))
    for file, verdict, dup, why in (("findings/h1-a.md", "detach", None, "detach"),
                                    ("findings/h1-b.md", "revise", None, "F-001.1"),
                                    ("findings/h1-b.md", "reject", None, "F-001.1"),
                                    ("findings/h1-c.md", "revise", "F-001", "only on an accept"),
                                    ("findings/h1-c.md", "accept", "F-009", "F-009"),
                                    ("findings/h1-c.md", "accept", "F-003", "one host"),
                                    ("report.md", "accept", "F-001", "finding draft")):
        extra = {"duplicate_of": dup} if dup else {}
        assert why in refused_text(call("verdict", file=file, verdict=verdict, reasoning="r", **extra)), (file, dup)
    assert pod.files == files and seen == []
    tool_text(call("verdict", file="findings/h1-b.md", verdict="detach", reasoning="another flaw"))
    tool_text(call("verdict", file="findings/h1-c.md", verdict="accept", reasoning="same flaw", duplicate_of="F-001"))
    assert seen == [("/workspace/findings/h1-b.md", "detach", None), ("/workspace/findings/h1-c.md", "accept", "F-001")]
    assert pod.files == files


@pytest.mark.security
def test_a_verdict_accepting_a_flaw_its_host_holds_accepted_is_refused_naming_the_finding_to_fold_it_into(tmp_path):
    """The reviewer learns of the duplicate from its own call, which names the `duplicate_of` to give."""
    ctx = worker_ctx(tmp_path, "reviewer")
    st, site = ctx.store, "app/upload.py:save"
    st.apply(finding_event("h1", "a", "rce-upload", "low", fix_site=site))
    st.apply(finding_event("h1", "b", "path-traversal", "low"))
    st.apply(finding_event("h1", "b", "path-traversal", "low", fix_site=site))
    st.apply({"kind": "finding.review", "id": "F-001", "verdict": "accept"})
    seen: list = []
    ctx.on_verdict = lambda w, rec: seen.append((rec["file"], rec["verdict"], rec["duplicate_of"]))
    ctx.reviews = frozenset({"findings/h1-b.md"})
    call = caller(mcp_over(ctx, MemoryPod({"/workspace/findings/h1-b.md": "# b\n"})))
    accept = {"file": "findings/h1-b.md", "verdict": "accept", "reasoning": "it holds"}
    assert "duplicate_of=F-001" in refused_text(call("verdict", **accept))
    assert seen == []
    tool_text(call("verdict", **accept, duplicate_of="F-001"))
    assert seen == [("/workspace/findings/h1-b.md", "accept", "F-001")]
