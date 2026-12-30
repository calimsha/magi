"""The frozen corpus of the replay gate: every archived engagement's worker tool calls and what a replay reads of the
engagement, as data (README.md, "The frozen corpus").

    freeze.py ARCHIVE CORPUS

ARCHIVE is `<engagements root>/_archive/labs`, read and never written: a ledger is read from a copy, by the code of the
checkout this file is in, which must read the ledger's version. CORPUS, outside any git work tree, gets a directory for
each engagement it does not hold yet; one it holds is kept as it is. An engagement's directory holds its
engagement.yaml, its calls (`tool_calls` of each transcript, in name order), the scope rules its ledger's state holds,
its ledger's gate events and uses, oldest first as the current models read them, each with its ledger position, the
role, binding and scope item of each worker's session, the first prompt of each reviewer transcript and the files of its
review as its session's served record names them, and its PoC hashes when it has any: no ledger file.
`replay.py` reads an engagement back (`load`) and records it in a fresh ledger (`seed`); `synthetic.py` writes its
engagement with `write`. CORPUS holds engagement data: it stays local and is never committed."""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from magi.engagement.models import Engagement
    from magi.state import EventStore

TRANSCRIPT = re.compile(r"^([a-z]+)-([0-9a-f]{6})-(.+)\.jsonl$")    # <role>-<6 hex>-<session id>.jsonl
ENGAGEMENT_FILE = "engagement.yaml"
CALLS = "calls.jsonl"
SCOPE_RULES = "scope_rules.json"
GATES = "gates.json"
SESSIONS = "sessions.json"
PROMPTS = "prompts.json"
ASSIGNED = "assigned.json"      # optional: a directory without it records no review's files
POC_HASHES = "poc-hashes"


@dataclass(frozen=True)
class Frozen:
    """An engagement of the corpus as a replay reads it."""
    dir: Path                           # holds engagement.yaml and the PoC hashes
    scope_rules: list[dict]
    gates: list[dict]                   # gate events and uses, each with its archived ledger position (`seq`)
    sessions: dict[str, dict]           # by worker id
    prompts: dict[str, str | None]      # each reviewer transcript's first prompt, by transcript name
    assigned: dict[str, list[str]]      # the files of its review, by transcript name, where its served record names them


def tool_calls(transcript: Path, engagement: str) -> tuple[list[dict], int]:
    """(the tool calls of one pi transcript in file order, each with the result text it got or None, how many lines are
    not JSON)."""
    calls: list[dict] = []
    results: dict[str | None, dict] = {}
    unreadable = 0
    with transcript.open(encoding="utf-8") as f:
        for n, line in enumerate(f):
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                unreadable += 1
                continue
            msg = rec.get("message") or {}
            if msg.get("role") == "assistant":
                calls += [{"eng": engagement, "transcript": transcript.name, "line": n, "ts": rec.get("timestamp"),
                           "id": c.get("id"), "tool": c.get("name"), "args": c.get("arguments")}
                          for c in msg.get("content") or [] if c.get("type") == "toolCall"]
            elif msg.get("role") == "toolResult":
                text = "".join(x.get("text", "") for x in msg.get("content") or [] if x.get("type") == "text")
                results[msg.get("toolCallId")] = {"result": text, "isError": msg.get("isError")}
    for c in calls:
        c.update(results.get(c["id"], {"result": None, "isError": None}))
    return calls, unreadable


def first_prompt(transcript: Path) -> str | None:
    """The text of the first user message of a pi transcript; None when it cannot be read or holds none."""
    try:
        with transcript.open(encoding="utf-8") as f:
            for line in f:
                try:
                    msg = json.loads(line).get("message") or {}
                except json.JSONDecodeError:
                    continue
                if msg.get("role") == "user":
                    c = msg.get("content")
                    return c if isinstance(c, str) else "".join(
                        b.get("text", "") for b in c or [] if isinstance(b, dict) and b.get("type") == "text")
    except OSError:
        return None
    return None


def recorded_reviews(transcript: Path) -> list[str] | None:
    """The files of the review a transcript's session was assigned, as pod keys, from the served record beside the
    transcript; None when the record does not give them."""
    from magi.engagement.layout import SERVED_SUFFIX

    try:
        served = json.loads(transcript.with_name(transcript.stem + SERVED_SUFFIX).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return served.get("reviews")


def read_ledger(src: Path) -> tuple[list[dict], list[dict], dict[str, dict]]:
    """(scope rules, gate events and uses oldest first, sessions by worker id) of the ledger of archived engagement
    `src`. It is read from a copy, since opening a ledger writes beside it."""
    from magi.state import DB_NAME, EventStore
    from magi.state import gates as GT
    from magi.state.models import parse_recorded

    with tempfile.TemporaryDirectory(prefix="magi-freeze-") as tmp:
        for f in (DB_NAME, f"{DB_NAME}-wal"):
            if (src / f).exists():
                shutil.copy2(src / f, Path(tmp) / f)
        store = EventStore(tmp)
        try:
            rules = list(store.state.get("scope_rules") or [])
            gates = [{"seq": e["seq"], **parse_recorded(e).model_dump(mode="json", by_alias=True,
                                                                        exclude={"actor", "stamp"}, exclude_none=True)}
                     for e in store.log.events(kinds=(*GT.EVENTS, GT.USE))]
            sessions = {r["worker_id"]: {"role": r["role"], "binding": r["binding"], "scope_item": r.get("scope_item")}
                        for r in store.runs.sessions()}
        finally:
            store.close()
    return rules, gates, sessions


def write(dest: Path, *, engagement: bytes, calls: list[dict], scope_rules: list[dict], gates: list[dict],
          sessions: dict[str, dict], prompts: dict[str, str | None], assigned: dict[str, list[str]],
          poc_hashes: Path | None = None) -> None:
    """Create the corpus directory `dest` of one engagement; `engagement` is the text of its engagement.yaml."""
    dest.mkdir(parents=True)
    (dest / ENGAGEMENT_FILE).write_bytes(engagement)
    (dest / CALLS).write_text("".join(json.dumps(c) + "\n" for c in calls), encoding="utf-8")
    for name, value in ((SCOPE_RULES, scope_rules), (GATES, gates), (SESSIONS, sessions), (PROMPTS, prompts),
                        (ASSIGNED, assigned)):
        (dest / name).write_text(json.dumps(value, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    if poc_hashes is not None and poc_hashes.is_dir():
        shutil.copytree(poc_hashes, dest / POC_HASHES)


def load(d: Path) -> Frozen:
    """The engagement of corpus directory `d`; the program exits, naming what is missing, when `d` holds none."""
    if missing := [f for f in (ENGAGEMENT_FILE, CALLS, SCOPE_RULES, GATES, SESSIONS, PROMPTS) if not (d / f).is_file()]:
        sys.exit(f"{d} holds no engagement of the frozen corpus: {', '.join(missing)} missing (README.md, \"The frozen "
                 "corpus\")")

    def read(name: str):
        return json.loads((d / name).read_text(encoding="utf-8"))
    return Frozen(d, read(SCOPE_RULES), read(GATES), read(SESSIONS), read(PROMPTS),
                  read(ASSIGNED) if (d / ASSIGNED).is_file() else {})


def seed(store: EventStore, eng: Engagement, frozen: Frozen) -> Counter[str]:
    """Record `frozen` in `store`, a fresh ledger of `eng`, through the store's own admission. Returns how many gate
    events that admission refused and so were left out, by event kind and, for an opening, gate kind."""
    from magi.coordinator.lock import CoordinatorLock
    from magi.state import Refused
    from magi.state import gates as GT
    from magi.state.models import PLANNER_QUESTION

    head = [{"kind": "engagement.init", "slug": eng.slug, "work": eng.work, "owner": eng.owner, "mode": eng.mode},
            *({"kind": "scope.rule", "host": r["host"], "action": r["action"], "note": r.get("note", "")}
              for r in frozen.scope_rules)]

    def record(**grant) -> Counter[str]:
        store.apply_many(head, **grant)
        at: dict[int, int] = {}                     # a gate event's archived position -> the one it takes here
        used: set[tuple] = set()                    # the archived position and gate of each close a use here brought
        left: Counter[str] = Counter()
        for e in frozen.gates:
            if e["kind"] == "gate.close" and (e.get("seq"), e["scope_item"], e.get("next_step")) in used:
                continue                            # the last use of an approval brings its close with it
            # a decision of an older ledger may carry an `opening`, which its model does not take
            event = {k: at.get(v, v) if k == "opening" else v for k, v in e.items()
                     if k != "seq" and not (k == "opening" and e["kind"] == "gate.decide")}
            if e["kind"] == "gate.open" and str(e.get("next_step", "")).startswith(PLANNER_QUESTION):
                event["actor"] = "planner"
            try:
                written = store.apply_many([event], **grant)
            except Refused:                         # as a gate about a finding, which this ledger does not hold
                left[" ".join(filter(None, (e["kind"], e.get("gate_kind"))))] += 1
                continue
            if "seq" in e:
                at[e["seq"]] = written.positions[0]
                if e["kind"] == GT.USE:
                    used.add((e["seq"] + 1, e["scope_item"], e["next_step"]))
        return left

    if not hasattr(store, "grant"):                 # an OLD code root whose store takes control records from anyone
        return record()
    lock = CoordinatorLock(store.dir, runs=False)
    lock.acquire()
    try:
        return record(grant=store.grant())
    finally:
        store.revoke()
        lock.release()


def freeze(src: Path, dest: Path) -> tuple[int, int]:
    """Write the corpus directory `dest` of archived engagement `src`; (how many calls it holds, how many transcript
    lines are not JSON)."""
    from magi.state import DB_NAME

    for f in (ENGAGEMENT_FILE, DB_NAME):
        if not (src / f).is_file():
            sys.exit(f"freeze: {src / f} is missing: {src.name} cannot be frozen")
    calls: list[dict] = []
    unreadable = 0
    transcripts = sorted((src / "transcripts").glob("*.jsonl"))
    for t in transcripts:
        got, bad = tool_calls(t, src.name)
        calls += got
        unreadable += bad
    reviewers = [t for t in transcripts if (m := TRANSCRIPT.match(t.name)) and m[1] == "reviewer"]
    prompts = {t.name: first_prompt(t) for t in reviewers}
    assigned = {t.name: files for t in reviewers if (files := recorded_reviews(t)) is not None}
    rules, gates, sessions = read_ledger(src)
    write(dest, engagement=(src / ENGAGEMENT_FILE).read_bytes(), calls=calls, scope_rules=rules, gates=gates,
          sessions=sessions, prompts=prompts, assigned=assigned, poc_hashes=src / POC_HASHES)
    return len(calls), unreadable


def inside_git_work_tree(path: Path) -> bool:
    """Whether `path`, which need not exist yet, lies in a git work tree."""
    d = path
    while not d.is_dir():
        d = d.parent
    try:
        r = subprocess.run(["git", "-C", str(d), "rev-parse", "--is-inside-work-tree"], capture_output=True, text=True,
                           check=False)
    except OSError:                                              # no git: no work tree either
        return False
    return r.stdout.strip() == "true"


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("archive", type=Path)
    ap.add_argument("corpus", type=Path)
    args = ap.parse_args()
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))     # the ledgers are read by this checkout
    archive, corpus = args.archive.resolve(), args.corpus.resolve()
    sources = sorted(p for p in archive.iterdir() if p.is_dir() and not p.name.startswith(".")) \
        if archive.is_dir() else []
    if not sources:
        sys.exit(f"freeze: no archived engagement under {archive}")
    if inside_git_work_tree(corpus):
        sys.exit(f"freeze: {corpus} is inside a git work tree: the corpus holds engagement data and stays out of one")
    os.umask(0o077)
    corpus.mkdir(parents=True, exist_ok=True)
    corpus.chmod(0o700)
    frozen = kept = total = unreadable = 0
    for src in sources:
        dest = corpus / src.name
        if dest.exists():
            kept += 1
            print(f"freeze: {src.name}: in the corpus already, kept")
            continue
        partial = corpus / f".{src.name}.partial"                   # a freeze cut short leaves no engagement behind
        shutil.rmtree(partial, ignore_errors=True)
        calls, bad = freeze(src, partial)
        partial.rename(dest)
        frozen, total, unreadable = frozen + 1, total + calls, unreadable + bad
        print(f"freeze: {src.name}: {calls} calls")
    print(f"freeze: {frozen} engagements frozen ({total} calls"
          + (f"; {unreadable} transcript lines are not JSON" if unreadable else "") + f"), {kept} kept -> {corpus}")


if __name__ == "__main__":
    main()
