"""Read a replay's outputs without printing engagement text.

    classify.py changes WORK_DIR [PANE] [--skip CLASS...]
    classify.py refusals OUT.jsonl

`changes` lists every call whose verdict class changed between OLD (`PANE-old-a.jsonl`) and NEW (`PANE-new.jsonl`) of a
`run.sh` work directory, and every call refused in both whose refusal text differs, keyed as `diff.py` keys a call
(`record_key`: engagement, transcript, index, a batch's part). Each call is shown whole and masked: a word in any script
that is not a known command or keyword becomes a placeholder that stands for it alone within that call (`w3` is the
same word everywhere in the call, two words never share one), a number `n7` likewise, any other non-ASCII character
`?`, ASCII punctuation and blanks kept, and the words a refusal names are marked `⟦…⟧`. Then the counts by direction
and tool, by refusal class, and for each changed call whose OLD class is not one of the `--skip` classes, how many
calls before it in its transcript changed too (a lifted call leaves effects in the fake pod that later calls read).

`refusals` counts the refused calls of one replay output by refusal class and by tool, and those the scope check refused
for a destination by the tier of the position the refused token stands in (a record's `scope`, which `replay.py` keeps
of a code root that tells the tier): counts only."""
from __future__ import annotations

import collections
import json
import re
import sys
from pathlib import Path

from diff import record_key

KNOWN = {"ssh", "sshpass", "scp", "sftp", "echo", "printf", "grep", "egrep", "awk", "sed", "cat", "head", "tail", "cut",
         "tr", "sort", "uniq", "wc", "xargs", "nc", "ncat", "netcat", "curl", "wget", "python", "python3", "perl",
         "ruby", "php", "node", "bash", "sh", "zsh", "dash", "cd", "ls", "find", "for", "while", "until", "do", "done",
         "if", "then", "else", "fi", "case", "esac", "in", "sudo", "env", "timeout", "nohup", "tee", "mkdir", "rm",
         "cp", "mv", "chmod", "touch", "ping", "nmap", "nxc", "netexec", "smbclient", "rpcclient", "ldapsearch",
         "impacket", "crontab", "at", "batch", "eval", "exec", "source", "export", "set", "unset", "true", "false",
         "test", "command", "which", "type", "function", "return", "local", "read", "dig", "nslookup", "host", "whois",
         "tcpdump", "socat", "proxychains", "openssl", "base64", "xxd", "jq", "powershell", "pwsh", "cmd",
         "Test-Connection"}
WORD = re.compile(r"[^\W\d]\w*|\d+")         # a word or a number, in any script
TOKEN = re.compile(rf"(?P<word>{WORD.pattern})|[^\x00-\x7f]")   # what a masked text replaces
SHOWN_RESULT = 400                          # characters of a refusal shown
SHOWN_CALL = 1500                           # characters of a masked call shown

# A refusal's class by the wording of the check that wrote it; the first match wins. A refusal of a run file's content
# carries the run file's marker and the inner refusal's wording, classed as `run file: <inner>`.
RUN_FILE = re.compile(r"\(run or read by this command\)|\(written by this command\)")
CLASSES = (("file name unspelled", re.compile(r"is a file name the line does not spell out")),
           ("directory unspelled", re.compile(r"lies under a directory the line does not spell out")),
           ("configuration write", re.compile(r"is a resolver or tool configuration|the line does not spell out, so it may be a resolver")),
           ("held too deep", re.compile(r"held deeper|deeper than")),
           ("written and run", re.compile(r"written and run by the same command line")),
           ("no readable file", re.compile(r"no readable file where this line runs it")),
           ("random targets", re.compile(r"picks random targets")),
           ("explicitly out", re.compile(r"explicitly out of scope|\(denied\)")),
           ("not in scope", re.compile(r"not in scope|unknown destination")),
           ("noise burst", re.compile(r"burst")),
           ("bulk delete", re.compile(r"bulk delete")),
           ("poc guard", re.compile(r"loot/pocs|quarantine")),
           ("too large", re.compile(r"larger than")),
           ("cd undecidable", re.compile(r"cannot tell whether|changes directory")))


class Masker:
    """One call's placeholders: each distinct word or number gets its own, the same at every use."""

    def __init__(self) -> None:
        self.names: dict[str, str] = {}

    def word(self, w: str) -> str:
        if w in KNOWN:
            return w
        if w not in self.names:
            self.names[w] = f"{'n' if w.isdigit() else 'w'}{len(self.names) + 1}"
        return self.names[w]

    def text(self, text: str, named: set[str]) -> str:
        return TOKEN.sub(lambda m: "?" if m.group("word") is None
                         else f"\u27e6{self.word(m.group(0))}\u27e7" if m.group(0) in named
                         else self.word(m.group(0)), text)


def refused(r: dict) -> bool:
    return r["verdict"] in ("REFUSED", "RUNNER")


def refusal_class(text: str) -> str:
    inner = next((name for name, rx in CLASSES if rx.search(text)), "other")
    return f"run file: {inner}" if RUN_FILE.search(text) else inner


def class_of(r: dict) -> str:
    return refusal_class(r.get("result") or "") if refused(r) else "passes"


def records(path: Path) -> dict[tuple, dict]:
    out = {}
    with path.open(encoding="utf-8") as f:
        for line in f:
            r = json.loads(line)
            if "meta" not in r:
                out[record_key(r)] = r
    return out


def differs(a: dict, b: dict) -> bool:
    return refused(a) != refused(b) or (refused(a) and a.get("result") != b.get("result"))


def show(a: dict, b: dict, way: str) -> None:
    args = a.get("args") or {}
    if isinstance(args, str):
        args = json.loads(args)
    text = str(args.get("command") or args.get("text") or args.get("content") or json.dumps(args))
    words = set(WORD.findall(text))
    named = {w for r in (a, b) if refused(r) for w in WORD.findall(r.get("result") or "") if w in words} - KNOWN
    m = Masker()
    shown = m.text(text, named)
    print(f"--- {way}: {a['tool']}  OLD {a['verdict'][:12]}  NEW {b['verdict'][:12]}")
    for label, r in (("OLD", a), ("NEW", b)):
        if refused(r):
            print(f"    {label} refusal: {m.text((r.get('result') or '')[:SHOWN_RESULT], named)!r}")
    print("    " + shown.replace("\n", " \u23ce ")[:SHOWN_CALL])


def changes(work: Path, pane: str, skip: list[str]) -> None:
    old, new = records(work / f"{pane}-old-a.jsonl"), records(work / f"{pane}-new.jsonl")
    counts: collections.Counter[str] = collections.Counter()
    classes: collections.Counter[str] = collections.Counter()
    changed = []
    for k in sorted(old):
        a, b = old[k], new.get(k)
        if b is None:
            counts["missing in NEW"] += 1
            continue
        if not differs(a, b):
            continue
        changed.append(k)
        way = ("lifted" if refused(a) and not refused(b) else "NEWLY REFUSED" if refused(b) and not refused(a)
               else "refused for another reason")
        counts[f"{way} {a['tool']}"] += 1
        classes[f"{way}: {class_of(a)} -> {class_of(b)}"] += 1
        show(a, b, way)
    for key, n in sorted((counts + classes).items()):
        print(f"== {key}: {n}")
    for k in changed:
        cls = class_of(old[k])
        if any(s in cls for s in skip):
            continue
        before = sum(1 for j in changed if j[:2] == k[:2] and j[2] < k[2])
        print(f"== cascade? {cls} -> {class_of(new[k])}: {before} changed call(s) before it in its transcript")


def position(scope: dict) -> str:
    """The label a refusal is counted under. One no policy relaxes and a merely undeclared one are told apart."""
    if scope["explicit"]:
        return f"{scope['tier']} position, excluded, held, random or unread"
    if scope["mentions_only"]:
        return "undeclared, every undeclared token in a mention position"
    return "undeclared, a token in a contact position"


def refusals(path: Path) -> None:
    counts: collections.Counter[str] = collections.Counter()
    tools: collections.Counter[str] = collections.Counter()
    positions: collections.Counter[str] = collections.Counter()
    total = 0
    for r in records(path).values():
        if r["verdict"].startswith(("SKIPPED", "HARNESS")):
            continue
        total += 1
        if refused(r):
            counts[class_of(r)] += 1
            tools[r["tool"]] += 1
            if "scope" in r:
                positions[position(r["scope"])] += 1
    print(f"replayed calls {total}, refused {sum(counts.values())}")
    for label, n in counts.most_common():
        print(f"  {n:6d}  {label}")
    print("refused by tool:", dict(tools.most_common(8)))
    if positions:
        print(f"refused for a destination, by its position: {sum(positions.values())}")
        for label, n in positions.most_common():
            print(f"  {n:6d}  {label}")


def main(argv: list[str]) -> None:
    if len(argv) >= 2 and argv[0] == "changes":
        rest = argv[2:]
        skip = rest[rest.index("--skip") + 1:] if "--skip" in rest else []
        positional = rest[:rest.index("--skip")] if "--skip" in rest else rest
        changes(Path(argv[1]), positional[0] if positional else "line", skip)
    elif len(argv) == 2 and argv[0] == "refusals":
        refusals(Path(argv[1]))
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main(sys.argv[1:])
