"""Close-outs over a bug bounty and over a client's engagement: the documents of each set, the text the pod holds of
them, and the pods and runtimes that show what a reporter or a review did."""
from fixtures.coordinator import FakeRuntime, calls_of, coordinator, lab
from fixtures.engyaml import amend_engagement
from fixtures.ledger_seed import journal_of
from fixtures.pod import FakeExec

from magi.coordinator import closeout as CO
from magi.runtime.request import ReportPart
from magi.state import EventStore


def _rounds(d) -> dict[str, list[tuple[int, str]]]:
    """Each document's deliverable reviews in the ledger of `d`, by name: (round, verdict), oldest first."""
    out: dict[str, list[tuple[int, str]]] = {}
    with EventStore(d) as s:
        for x in s.state.get("deliverable_reviews") or []:
            out.setdefault(x["artifact"].removeprefix("/workspace/"), []).append((x["round"], x["verdict"]))
    return out


def _reporter_sessions(rt) -> list[str]:
    """What each reporter session of `rt` was asked to do, sorted."""
    return sorted(x["objective"].split(" for engagement ")[0] for x in calls_of(rt, "reporter"))


def _session(rt, role: str, start: str, name: str) -> dict:
    """The one `role` session of `rt` whose objective opens with `start` and names document `name`."""
    [call] = [x for x in calls_of(rt, role) if x["objective"].startswith(start) and f"/workspace/{name}" in x["objective"]]
    return call


_BOUNTY_SET = ["analysis.md", "deliverables/index.md", "deliverables/F-001.md", "deliverables/F-002.md"]


class _SetRuntime(FakeRuntime):
    """Keeps the names of the documents each reporter session may write."""

    def __init__(self, script):
        super().__init__(script)
        self.writable: list[list[str]] = []

    async def run_worker(self, eng_dir, request, binding, **hooks):
        if isinstance(request.part, ReportPart):
            self.writable.append(sorted(request.part.deliverables))
        return await super().run_worker(eng_dir, request, binding, **hooks)


# What the pod holds of a per-finding report: the platform reads it as written, so its heading names no finding id.
_REPORT_HEADING = {f"deliverables/F-00{n}.md": f"report {word}" for n, word in enumerate(("one", "two", "three"), 1)}


def _body(name: str, tag: str = "") -> str:
    """The text of document `name` in the pod: a heading that names it, then `tag`."""
    return f"# {_REPORT_HEADING.get(name, name)}{tag}\n"


def _pod_of(*names, tag=""):
    return {f"/workspace/{n}": _body(n, tag) for n in names}


def _accepted(c, title: str, severity: str, artifact: str) -> None:
    """A finding recorded in the ledger of `c` and accepted by its review."""
    c.store.apply({"kind": "finding.add", "title": title, "severity": severity, "artifact": artifact})
    c.store.apply({"kind": "finding.review", "id": c.store.state["findings"][-1]["id"], "verdict": "accept"})


def _bounty(tmp_path, script, files, *severities, **deliverable):
    """A bug bounty whose ledger holds an accepted finding per severity (F-001 …, in order) and whose pod holds
    `files`; `deliverable` are its settings. Returns the engagement directory, the runtime and the coordinator."""
    d = lab(tmp_path, type_="bugbounty", mode="auto")
    if deliverable:
        amend_engagement(d, deliverable=deliverable)
    rt = _SetRuntime(script)
    c = coordinator(d, rt, files)
    for n, sev in enumerate(severities, 1):
        _accepted(c, f"{sev} bug", sev, f"evidence/f{n}.txt")
    return d, rt, c


_SUMMARY = ("The assessment showed that two pages of the application answer requests they should refuse, so a visitor "
            "reads data that belongs to other customers. Neither needs an account, and both rest on the same missing "
            "check in the application's request handling.")
_CLIENT_SET = ["analysis.md", "executive-summary.md", "report.md"]


def _report_text(*fids: str, summary: bool = True) -> list[dict]:
    """What a reporter records: the report text of the findings `fids`, each description telling its finding by
    number, then the executive summary."""
    texts = [{"kind": "finding.report", "id": fid,
              "description": f"The page answers without checking who asks; this is the description of finding {int(fid[2:])}.",
              "business_risk": "A visitor reads records that belong to other customers of the organisation.",
              "remediation_high": "Check the caller's rights before the page answers.",
              "remediation_technical": "Call the access check at the top of the handler, before the record is loaded."}
             for fid in fids]
    return [*texts, *([{"kind": "report.summary", "summary": _SUMMARY}] if summary else [])]


def _client(tmp_path, script, *severities):
    """A client's engagement whose ledger holds an accepted finding per severity (F-001 …) and whose pod holds the
    analysis. Returns the engagement directory, the runtime, the coordinator and the pod's files."""
    d = lab(tmp_path, type_="client", mode="auto")
    rt = _SetRuntime(script)
    files = _pod_of("analysis.md")
    c = coordinator(d, rt, files)
    for n, sev in enumerate(severities, 1):
        _accepted(c, f"{sev} page", sev, f"evidence/f{n}.txt")
    return d, rt, c, files


def _stale(why: str) -> str:
    """The banner of a document that ships as the text an earlier review accepted."""
    return CO.STALE_BANNER.format(why=why)


_AWS_KEY = "AKIA" + "IOSFODNN7EXAMPLE"           # an AWS access key id: what the promotion's secret audit flags
_KEYED = f"key = {_AWS_KEY}\n"


def _told(d, name: str) -> list[str]:
    """The operator's journal entries of the ledger of `d` that name `name`, oldest first."""
    return [e["text"] for e in journal_of(d, "operator") if name in e["text"]]


class _NoWriteAt(FakeExec):
    """A pod that takes no write at `path`: the file there stays as the test left it."""

    def __init__(self, files: dict[str, str], path: str):
        super().__init__(files)
        self.path = path

    def write_file(self, path, content, worker_id="operator"):
        if path == self.path:
            raise PermissionError(f"{path} is read-only")
        return super().write_file(path, content, worker_id)


def _banner(reason: str) -> str:
    return (f"> **UNREVIEWED DRAFT** — the deliverable review produced no verdict ({reason}); nothing in this "
            "document has been checked by a reviewer.\n\n")
