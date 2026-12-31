"""The prompts of a session: its system prompt, its first message and what it is sent when it is resumed
(`docs/architecture/stages.md`, "Stages and sessions").

The system prompt holds nothing of one worker. It follows from the arguments of `build_system_prompt` and the content
alone, so that sessions with the same ones, and a resumed session, send the prefix their provider has cached.

What differs from one worker to the next goes into the first message, which opens with what most sessions of a role read
alike, for the same reason. The eviction never shortens it, so what it holds stays in the context to the session's end.
"""
from __future__ import annotations

import re
from collections.abc import Collection, Mapping, Sequence
from collections.abc import Set as AbstractSet
from datetime import UTC, datetime
from pathlib import Path
from types import MappingProxyType
from typing import get_args

from magi.config import schema
from magi.engagement import browsers
from magi.engagement.models import Engagement, is_pod_repo
from magi.engagement.profile import OwnerProfile, WorkProfile, gate_policy_in_force, installs_in_force
from magi.engagement.render import PROSE
from magi.engagement.settings import reads
from magi.mcp.handback import takes
from magi.mcp.registry import served
from magi.mcp.results import feedback_part, planner_part
from magi.skills import checklists as CL
from magi.skills import topics
from magi.skills.service import SkillsService
from magi.state import families, labels, rank
from magi.state import gate_table as TB
from magi.state.models import GateKind
from magi.state.modes import MODES, Contact, GatePolicy, Work
from magi.state.tracks import ROW_KINDS

MAX_SKILL_CHARS = 24_000     # of one skill file a first message carries


def skill_families(skills: SkillsService) -> str:
    """The skill names alone, for every role that has the skill tools: `skill_list` tells the rest."""
    return ("Skills (your assignment inlines the spine of the one it names and its stage's material; skill_ref "
            "opens a skill's references, skill_load its spine; skill_list gives each skill's description and its "
            "references; skill_search finds a term across every skill and reference): "
            + ", ".join(sorted(m.name for m in skills.index())))


def skill_catalogue(skills: SkillsService) -> str:
    """The skills with their descriptions and references, for the planner: it names a stage's skill and references and
    has no skill tool to look them up."""
    return ("Skills (name: first sentence of the description [refs: its references]). `skill` is one exact name "
            "from this list, never a family prefix; `refs` are names listed for THAT skill only:\n"
            + skills.index_text())


# how the gate line words each policy: for the kinds it lists, and for "every other kind"
_LISTED: dict[GatePolicy, str] = {"auto_log": "approved and logged", "deny": "denied",
                                  "block": "wait for the operator"}
_REST: dict[GatePolicy, str] = {"auto_log": "is approved and logged", "deny": "is denied",
                                "block": "waits for the operator"}
# and what a command does that opens a gate of the target owner's file by itself (`OwnerProfile.asks`)
_ASKED = {TB.DESTROY: "destroys a store or a tree whole", TB.STOP: "stops or restarts a machine or a service", TB.FLOOD: "floods it"}


def gate_line(eng: Engagement, owner: OwnerProfile, contact: Contact) -> str:
    """The gate policy in force as the system prompt states it. The sentences after the policies restate rules that the
    coordinator (`policy.py`, `gates.py`) and `mcp/tools_ledger.py` (fixtures) decide, and must follow them."""
    by: dict[GatePolicy, list[str]] = {p: [] for p in _LISTED}
    for kind in get_args(GateKind):
        by[gate_policy_in_force(eng, owner, contact, kind)].append(kind)
    rest = max(by, key=lambda p: len(by[p]))
    line = ("Gate policy: " + "; ".join(f"{_LISTED[p]}: {', '.join(k)}" for p, k in by.items() if k and p != rest)
            + f"; every other kind {_REST[rest]}.")
    if "scope" in by["auto_log"]:
        line += (" A scope or new-host gate is approved only for what the target led you to; any other host's waits."
                 if MODES[eng.mode].self_scoping else
                 " A scope gate is approved only for a private address or lab-TLD name; any other host's "
                 + ("is denied." if MODES[eng.mode].unattended else "waits."))
    if "cred-use" in by["auto_log"]:
        line += " A credential you record is approved on record: no cred-use gate."
    if installs_in_force(eng, owner) == "auto":
        line += " This engagement installs for you: a tool_request is approved without the operator."
    if owner.unremovable == "operator":
        line += (" Creating a fixture registered `removable: false` is decided as a state-change too, until the operator "
                 "approves its `type` on your host; once he denies the type there, a request for it is refused.")
    line += (" A bulk delete (a loop over a directory, a date or pattern filter, an SQL DELETE of every row or by `<`, "
             "`>` or `BETWEEN` alone) outside /workspace and /tmp " + (
                 "is refused as any destructive step." if "destructive" in eng.roe.refusals else
                 "waits for the operator in every mode: it is refused and its destructive gate opens for you."))
    if held := [does for ask, does in _ASKED.items() if ask in owner.asks and TB.TABLE[ask].policy not in eng.roe.refusals]:
        line += (f" A command at a target that {', or '.join(held)} waits for him in every mode too, whatever he approved of its kind: "
                 "its gate opens for you.")
    return line


# What a reviewer session is assigned: a target's finding drafts, a row's coverage verdict, the second review of
# accepted findings, a document of the deliverable set.
DRAFTS, VERDICT, CONFIRMATION, DELIVERABLE = "drafts", "verdict", "confirmation", "deliverable"
REVIEW_KINDS: tuple[str, ...] = (DRAFTS, VERDICT, CONFIRMATION, DELIVERABLE)
# What a scout session is assigned: a list or a range, a repository, a handler's task, a host the operator picked.
SCOUT_LIST, SCOUT_REPOSITORY, SCOUT_HELPER, SCOUT_LEAD = "list", "repository", "helper", "lead"
# What an engagement has (`traits`): hosts to cover, a repository in scope, a document that prints recorded report text.
HOSTS, REPO, VIEWS = "hosts", "repo", "views"
# What a planner is: the brief intake, a one-shot call that answers in JSON with no tool, or a turn of its session.
CALL, SESSION = "call", "session"
# The facts of a session a marker may name, each with the values it takes (None: a role's name)
FACTS: Mapping[str, tuple[str, ...] | None] = MappingProxyType({
    "roles": None, "work": get_args(Work), "has": (HOSTS, REPO, VIEWS), "row": tuple(ROW_KINDS),
    "review": REVIEW_KINDS, "scout": (SCOUT_LIST, SCOUT_REPOSITORY, SCOUT_HELPER, SCOUT_LEAD),
    "planner": (CALL, SESSION)})
# A session's facts: a fact → the values the session has; None, or absent: its caller does not know it
Facts = Mapping[str, AbstractSet[str] | None]

# A marker is a line of its own. It may name several facts, joined by `; `, and the session must match them all. The
# part it opens ends at the marker's first fact and stays inside one section; a part inside another is read by the
# sessions both name. What no marker names is read by every session. Each marker is checked, whoever the session is.
_MARKER = re.compile(r"<!-- (/?)(.+) -->\n?")


class ContentFault(ValueError):
    """A file of `content_files` is missing or does not read; the message names it. The fault is the content's and is
    never charged to a worker or a binding."""


def traits(eng: Engagement, work: WorkProfile) -> frozenset[str]:
    """The values of a marker's `has` that hold for the engagement."""
    views = any(d.view in PROSE for d in work.deliverables)
    has = ((HOSTS, work.coverage_unit == "host"), (REPO, any(e.kind == "repo" for e in eng.scope.in_)), (VIEWS, views))
    return frozenset(name for name, it in has if it)


def session(role: str, eng: Engagement, work: WorkProfile, row: str | None = None,
            review: Collection[str] | None = None, planner: str | None = None,
            scout: str | None = None) -> dict[str, frozenset[str] | None]:
    """The facts of a `role` session on `eng`. An argument left None is a fact the caller does not know, or that the
    session does not have, and leaves no part of a prompt out. ValueError for a value `FACTS` does not hold."""
    facts = {"roles": frozenset({role}), "work": frozenset({eng.work}), "has": traits(eng, work),
             "row": None if row is None else frozenset({row}), "review": None if review is None else frozenset(review),
             "planner": None if planner is None else frozenset({planner}),
             "scout": None if scout is None else frozenset({scout})}
    for fact in ("row", "review", "planner", "scout"):
        if unknown := sorted((facts[fact] or frozenset()) - set(FACTS[fact] or ())):
            raise ValueError(f"unknown {fact} {', '.join(unknown)} (known: {', '.join(FACTS[fact] or ())})")
    return facts


def _reads(when: str, facts: Facts, roles: Collection[str] | None = None) -> bool:
    """Whether a session of `facts` reads what the marker `when` marks. A fact its caller does not know excludes
    nothing. ValueError for a fact or a value `FACTS` does not hold and, given `roles`, for a role not among them."""
    named: dict[str, frozenset[str]] = {}
    for term in when.split("; "):
        fact, _, values = term.partition(": ")
        known = roles if fact == "roles" else FACTS.get(fact, ())
        if fact not in FACTS or fact in named or not values.split() or (
                known is not None and set(values.split()) - set(known)):
            raise ValueError(f"marker `{when}` names no fact of a session in `{term}`")
        named[fact] = frozenset(values.split())
    return all((given := facts.get(fact)) is None or given & values for fact, values in named.items())


def text_for(text: str, facts: Facts, roles: Collection[str] | None = None) -> str:
    """`text` as a session of `facts` reads it. A marker is a line `<!-- <fact>: <values> -->`: right under a `## `
    heading it says who reads that section, elsewhere who reads the part up to `<!-- /<fact> -->`."""
    out: list[str] = []
    section = True                              # the session reads the section the line is in
    parts: list[tuple[str, bool, int]] = []     # the open parts, the innermost last: closing fact, whether read, line
    heading: str | None = None                  # a `## ` heading whose next line may name who reads its section
    for n, line in enumerate(text.splitlines(keepends=True), 1):
        marker = _MARKER.fullmatch(line)
        try:
            if marker is None and "<!--" in line:
                raise ValueError("a marker is a line of its own")
            if heading is not None:
                names_section = marker is not None and not marker[1]
                section = _reads(marker[2], facts, roles) if marker is not None and names_section else True
                out += [heading] if section else []
                heading = None
                if names_section:
                    continue
            if line.startswith("## "):
                if parts:
                    raise ValueError(f"the part `{parts[-1][0]}` is open at a section's heading")
                heading = line
            elif marker is None:
                if section and all(read for _, read, _ in parts):
                    out.append(line)
            elif not marker[1]:
                parts.append((marker[2].partition(":")[0], _reads(marker[2], facts, roles), n))
            elif parts and parts[-1][0] == marker[2]:
                parts.pop()
            else:
                raise ValueError(f"`/{marker[2]}` closes no open part")
        except ValueError as e:
            raise ValueError(f"line {n}: {e}") from None
    if parts:
        raise ValueError(f"line {parts[-1][2]}: the part `{parts[-1][0]}` is never closed")
    return "".join(out) + (heading or "")


def prompt_roles(content_dir: Path) -> frozenset[str]:
    """The roles with a prompt of their own, which are those a marker may name."""
    return frozenset(p.stem for p in (content_dir / "roles").glob("*.md"))


def content_files(content_dir: Path) -> list[Path]:
    """The files a run checks before its first session, and again when one of them changes (`check_content`)."""
    return [content_dir / "rules" / "core.md",
            *(content_dir / "roles" / f"{role}.md" for role in sorted(prompt_roles(content_dir))),
            content_dir / topics.FILE, content_dir / families.FILE, content_dir / rank.FILE, content_dir / labels.FILE,
            content_dir / browsers.FILE, *CL.files(content_dir),
            *sorted((content_dir / "work").glob("*.yaml"))]


def content_stamp(content_dir: Path) -> tuple[tuple[str, int, int], ...]:
    """What `content_files` are now, as far as a stat tells. When it changes, `check_content` is due again."""
    stamp = []
    for path in content_files(content_dir):
        try:
            st = path.stat()
        except OSError:
            stamp.append((str(path), -1, -1))
        else:
            stamp.append((str(path), st.st_mtime_ns, st.st_size))
    return tuple(stamp)


def _read(path: Path, facts: Facts, roles: Collection[str]) -> str:
    """The file at `path` as a session of `facts` reads it (`text_for`)."""
    try:
        return text_for(path.read_text(), facts, roles)
    except (ValueError, OSError) as e:
        raise ContentFault(f"content invalid: {path}: {e}") from None


def check_content(content_dir: Path) -> None:
    """Raise ContentFault for the first of `content_files` that does not read, so that a run stops before a session
    meets it."""
    roles = prompt_roles(content_dir)
    for path in content_files(content_dir):
        if path.suffix == ".md":
            _read(path, {}, roles)
    try:
        topics.load(content_dir)
        families.load(content_dir)
        rank.load_labels(content_dir)
        browsers.load(content_dir)
        for path in CL.files(content_dir):
            CL.read_skill(content_dir, path.parent.name)
        for path in sorted((content_dir / "work").glob("*.yaml")):
            CL.work_keys(content_dir, path.stem)
    except (CL.ChecklistFault, ValueError) as e:
        raise ContentFault(f"content invalid: {e}") from None


def build_system_prompt(content_dir: Path, role: str, eng: Engagement, work: WorkProfile, owner: OwnerProfile,
                        skills: SkillsService, *, row: str | None = None,
                        review: Collection[str] | None = None, planner: str | None = None,
                        scout: str | None = None) -> str:
    """The system prompt of a `role` session, with the parts of the rules and the role prompt it reads. Nothing of one
    worker may enter it: see the module docstring. ContentFault when a file does not read."""
    facts, roles = session(role, eng, work, row, review, planner, scout), prompt_roles(content_dir)
    core = _read(content_dir / "rules" / "core.md", facts, roles)
    role_md = _read(content_dir / "roles" / f"{role}.md", facts, roles)
    sections = f" Finding draft sections: {', '.join(work.finding_sections)}." if role in schema.roles("drafts") else ""
    parts = [
        (f"You are the **{role}** worker of MAGI (magi), an authorized security-assessment harness, on engagement "
         f"`{eng.slug}` (work {eng.work}, target owner {eng.owner}). {MODES[eng.mode].prompt} "
         f"{gate_line(eng, owner, work.contact)}{sections}"),
        ("Your only tools are the magi tools attached to this session; there is no other file system or shell. "
         "Your first message carries the rules of engagement, the skill spine, the assignment and the ledger digest."),
        core, role_md, skill_catalogue(skills) if role == "planner" else skill_families(skills),
    ]
    return "\n\n---\n\n".join(parts)


def _assignment(role: str, scope_item: str | None, objective: str, stop_condition: str, skill: str | None,
                port: int | None = None, extra: str = "", tools: Collection[str] | None = None) -> str:
    """The assignment block. It names the tools of the role that the session is not served (`tools`; None: all are),
    because the rules and the skills, written for every session, speak of them."""
    tools = served(role) if tools is None else tools
    lines = [f"Assignment ({role})."]
    if scope_item:
        lines.append(f"Scope item you own: {scope_item}")
    if withheld := sorted(served(role) - set(tools)):
        lines.append(f"Tools of your role not served in this session: {', '.join(withheld)} (what the rules and the "
                     "skills say of them is for other sessions)")
    lines.append(f"Objective: {objective}")
    lines.append(f"Stop condition: {stop_condition}")
    if skill:
        lines.append(f"Skill for this assignment: {skill} (its spine is inlined above)")
    if port:
        lines.append(f"Callback/listener port allocated to you: {port} (bind only ports the harness allocated to you"
                     + ("; listener_request books another)" if "listener_request" in tools else ")"))
    if extra.strip():
        lines.append(extra.strip())
    return "\n".join(lines)


def _when(t: datetime | None) -> str:
    return t.astimezone(UTC).strftime("%Y-%m-%d %H:%M UTC") if t else "open"


_LINE_TOOLS = ("exec", "exec_batch", "job_start", "session_send", "gui_type")     # the rate limit refuses lines of theirs

_BRIEFS_OWN = "a whole sentence is the brief's own and holds as it reads"


def roe_block(eng: Engagement, role: str, *, document: bool = False, tools: Collection[str] = ()) -> str:
    """The rules of engagement as the prompt of a `role` session states them, "" when there is none to state. `document`: it
    reviews a document of the deliverable set. `tools` is what it is served: the rate limit names those of them whose
    lines it refuses."""
    roe, lines = eng.roe, []
    if roe.about:
        lines.append("- What this engagement is: " + " ".join(roe.about))
    if roe.window and (roe.window.start or roe.window.end):
        lines.append(f"- Testing window: {_when(roe.window.start)} → {_when(roe.window.end)}. Outside it no worker starts "
                     "and a session in flight is told to wrap up.")
    if roe.blackout:
        lines.append("- Blackouts (no testing): " + "; ".join(f"{_when(b.start)} → {_when(b.end)}" for b in roe.blackout))
    if roe.rate_limit_rps:
        limited = "/".join(t for t in _LINE_TOOLS if t in tools)
        lines.append(f"- Rate limit: {roe.rate_limit_rps:g} request(s)/s to targets across every worker of this engagement."
                     + (f" {limited} lines that contact a target are refused past it; keep each tool's own "
                        "rate under it (nmap --max-rate, ffuf -rate, hydra -t)." if limited else ""))
    for e in eng.scope.in_:
        if e.kind == "repo" and is_pod_repo(e.value):
            lines.append(f"- Source {e.value}: already in the pod; audit that tree in place (never clone, pull or modify "
                         "it). In a git checkout `git rev-parse HEAD` is the commit every finding and the provenance name; "
                         f"otherwise name {e.value} and the file paths")
        elif e.kind == "repo":
            lines.append(f"- Source {e.value}: audit commit {e.commit} (check out exactly this one)" if e.commit else
                         f"- Source {e.value}: audit its default branch's head; the first clone under /workspace fixes "
                         "that commit for the whole audit (reuse that tree, never pull), and `git rev-parse HEAD` in it "
                         "is the commit every finding and the provenance name")
    for e in eng.scope.in_:
        if e.after:
            lines.append(f"- Order: {e.value} is not touched (no request, no scan) until the coverage of "
                         f"{', '.join(e.after)} is closed")
        if e.code:
            lines.append(f"- Source code of {e.value}: {e.code}. Its audit's accepted findings are reproduced live on "
                         f"{e.value}; a live draft of one of their root causes is that finding's instance")
    if eng.scope.out:
        lines.append("- Excluded targets (scope.out — never contact, never test): " + ", ".join(e.value for e in eng.scope.out))
    if eng.scope.login_only:
        lines.append("- Login-only hosts (scope.login_only — reach them to log in, never test them: no scan, no probe of "
                     "the provider, no finding on one): " + ", ".join(eng.scope.login_only))
    if roe.refused:
        lines.append("- Refused steps, by kind of gate (never taken and never asked for, in any mode and whatever was approved before): "
                     + "; ".join(r.step + (f' ("{r.sentence}")' if r.sentence else "") for r in roe.refused))
    if roe.crack_lists:
        lines.append(f"- Offline cracking with the pod's own copy of {', '.join(roe.crack_lists)}, any rule files included, is approved "
                     "(roe.crack_lists): it needs no gate. Any other guess does (rules/core.md §2)")
    if roe.logins:
        lines.append(f"- Logins (roe.logins): one account gets at most {roe.logins.tries} in any {roe.logins.minutes} minutes, whichever session, "
                     "tool or scan sends them. The harness counts them before a command runs, and one past that waits for a gate (rules/core.md §2)")
    if roe.reserved_accounts:
        lines.append("- Reserved accounts (roe.reserved_accounts — nobody logs in to one or changes it, its password, its groups or its "
                     "state, in any mode and whatever was approved): " + ", ".join(roe.reserved_accounts))
    if roe.scan.headers:
        lines.append("- Every web request to a target carries, beside the browser's name and in the same way: " + "; ".join(roe.scan.headers))
    if roe.prohibited:
        lines.append(f"- Prohibited techniques ({_BRIEFS_OWN}): " + "; ".join(roe.prohibited))
    if roe.allowed:
        lines.append(f"- Explicitly allowed techniques ({_BRIEFS_OWN}): " + "; ".join(roe.allowed))
    # a credential is shown by label, type, role and pod path: its secret never leaves its file
    if roe.provided_credentials:
        lines.append("- Provided credentials (client-supplied: use each only as stated and only on its targets):")
        for c in roe.provided_credentials:
            lines.append(f"  - {c.label} ({c.type}{f', role {c.role}' if c.role else ''}) at {c.ref}" + (f" — use: {c.use}" if c.use else "")
                         + f" — targets: {', '.join(c.targets) if c.targets else 'every scope.in target'}")
    if roe.rating and reads("roe.rating", role, document=document):
        lines += [f"- How findings are rated, and what is known or accepted already ({_BRIEFS_OWN}):", *(f"  - {s}" for s in roe.rating)]
    if roe.delivery and reads("roe.delivery", role, document=document):
        lines += [f"- What is delivered ({_BRIEFS_OWN}):", *(f"  - {s}" for s in roe.delivery)]
    if roe.contacts and reads("roe.contacts", role, document=document):
        lines.append("- Client contacts: " + "; ".join(roe.contacts))
    if roe.ineligible and reads("roe.ineligible", role, document=document):
        lines.append("- Ineligible finding classes (not paid by the programme): " + "; ".join(roe.ineligible) + ". A "
                     "finding the reporter judges to belong to one is listed in the index appendix with its reason "
                     "instead of getting its own report.")
    if not lines:
        return ""
    head = ("# Rules of engagement (what the work ran under: the harness writes their section of a client's report, you state none)" if role == "reporter"
            else "# Rules of engagement (binding: they override the objective)")
    return head + "\n" + "\n".join(lines)


def build_first_message(role: str, scope_item: str | None, objective: str, stop_condition: str, *,
                        skill: str | None = None, port: int | None = None, extra: str = "", roe: str = "", brief: str = "",
                        digest: str = "", denials: str = "", spine: str = "", material: Sequence[str] = (),
                        tooling: str = "", tools: Collection[str] | None = None, tail: str = "") -> str:
    """The first message of a fresh session: first what most sessions of the role read alike, then what is the row's
    own, so that a provider's cached prefix carries over from one session to the next."""
    parts: list[str] = []
    if roe.strip():
        parts.append(roe.strip())
    if brief.strip():
        parts.append("# Engagement brief\nNobody has turned it into rules and orders yet, so it stands here as the operator wrote it.\n\n" + brief.strip())
    if tooling.strip():
        parts.append("# Pod tooling\n" + tooling.strip())
    if skill:
        parts.append(_spine_part(skill, spine))
    if material:
        parts.append(_material_part(material))
    if denials.strip():
        parts.append("# Denied steps\n" + denials)
    parts.append(_assignment(role, scope_item, objective, stop_condition, skill, port, extra=extra, tools=tools))
    if digest.strip():
        parts.append("# Ledger digest\n" + digest.strip())
    if tail.strip():
        parts.append(tail.strip())
    parts.append("Work the assignment with your tools, then call handback and end your turn.")
    return "\n\n---\n\n".join(parts)


def _material_part(material: Sequence[str]) -> str:
    return ("# Stage material\nThe material to work this stage from: each block is what the call on its first line "
            "returns, so make no call for it.\n\n" + "\n\n".join(material))


def bounded(text: str, call: str) -> str:
    """Skill file `text` cut to MAX_SKILL_CHARS; a cut one names `call`, which returns it whole."""
    body = text.strip()
    return body if len(body) <= MAX_SKILL_CHARS else (
        body[:MAX_SKILL_CHARS].rstrip() + f"\n\n… (truncated at {MAX_SKILL_CHARS} chars; {call} returns the whole file)")


# The continuations that start a stage: one of the row's own, or one aside while the stage in course stands
STAGE_KINDS = ("stage", "aside")


def _spine_part(skill: str, spine: str) -> str:
    if not spine.strip():
        return f"# Skill spine: {skill}\nThe spine could not be inlined; call skill_load('{skill}') before acting."
    return f"# Skill spine: {skill}\n" + bounded(spine, f"skill_load('{skill}')")


def stage_continuation(kind: str, objective: str, stop: str, *, producer: str | None = None, extra: str = "",
                       orders: str = "", skill: str | None = None, spine: str = "", material: Sequence[str] = (),
                       tail: str = "") -> str:
    """The prompt of a resumed session that starts a stage (`kind`, of `STAGE_KINDS`). `skill`, `spine` and `material`
    are only what the session does not hold yet."""
    by = f" (produced by: {producer})" if producer else ""
    head = (f"# A new stage{by}\nYour last stage ended. This stage replaces your assignment; the steers given before "
            "this point were the earlier stage's and no longer apply." if kind == "stage" else
            f"# A stage aside{by}\nThe stage in course stands; this is a task of its own that says nothing about the "
            "row's coverage.")
    parts = [f"{head}\n\nObjective: {objective.strip()}\nStop condition: {stop.strip()}"]
    if extra.strip():
        parts.append(extra.strip())
    if orders.strip():
        parts.append(orders.strip())
    if skill:
        parts.append(_spine_part(skill, spine))
    if material:
        parts.append(_material_part(material))
    if tail.strip():
        parts.append(tail.strip())
    parts.append("Work this stage with your tools, then call handback and end your turn.")
    return "\n\n---\n\n".join(parts)


def build_continuation(kind: str, text: str, extra: str = "", tail: str = "", orders: str = "") -> str:
    """The prompt of a session that goes on with what is in course, resumed or steered; `kind` says why it is sent.
    The session already holds its assignment."""
    heads = {
        "revise": "Reviewer verdict on your drafts: revise.",
        "steer": "Operator steer (authoritative; supersedes earlier instructions).",
        # names no author: the steers after it stand under a heading of their author
        "interrupt": "Your turn was stopped for a steer. Read it before anything else.",
        "continue": "Continuation of your assignment.",
    }
    # The planner's block and the review feedback's come first, with words of their own that say whose they are. The
    # operator's head stands over the rest alone, and is left out when there is no rest.
    planner, text = planner_part(text) if kind == "steer" else ("", text)
    feedback, text = feedback_part(text) if kind == "steer" else ("", text)
    lines = [block for block in (planner, feedback) if block]
    if text.strip() or not lines:
        lines += [heads.get(kind, "Continuation."), text.strip()]
    lines += [part.strip() for part in (extra, orders, tail) if part.strip()]
    lines.append("Your assignment, scope item and stop condition are unchanged. Continue with your tools; "
                 "when done, call handback and end your turn.")
    return "\n".join(lines)


# what a role's `notes` are for, for each role whose hand-back has them (`mcp/handback.py`)
_NOTES_ASK = {
    "handler": ("what a fresh session needs that the ledger cannot carry: your hypothesis, what you were waiting for "
                "or retrying and what you would try instead"),
    "screen": "what the next screen helper on this surface host needs: the window as you leave it and what you tried",
}


def handback_ask(role: str) -> str:
    """What a wrap-up turn asks of `role`'s hand-back. It names only fields the role's `handback` takes: the tool's
    schema refuses any other."""
    ask = "call handback now. Its `summary` says what is done, what is not and where you stopped"
    if takes(role, "notes"):
        ask += f"; its `notes` carry {_NOTES_ASK[role]}"
    if takes(role, "next_objective"):
        ask += ("; give a precise `next_objective` and `next_stop_condition`: a fresh session continues from the "
                "ledger; omit both when no work remains")
    return ask + "."


# The first line of every wrap-up prompt: the pi extension knows the turn by it and bounds its model calls
# (`docker/runner-pi/stop.ts`).
WRAPUP_MARKER = "[magi: wrap-up turn]\n"


def wrap_up(template: str, role: str, **fields: str) -> str:
    """A wrap-up prompt from `template`: its `{ask}` is `handback_ask`, its other placeholders are `fields`."""
    return WRAPUP_MARKER + template.format(ask=handback_ask(role), **fields)
