"""Compare two replay runs of the same archived calls (`replay.py` outputs).

    diff.py OLD.jsonl NEW.jsonl [--report FILE] [--identical]

`changed N` counts the calls whose verdict differs between the runs, each command of a batch a call of its own (its
`part`). The report gives the per-tool table (replayed, skipped and why, changed), every changed call (tool, arguments,
both verdicts and result texts), the calls whose verdict agrees but whose result text or side effects (what reached the
pod, the display, the pane) differ, the harness errors, the code root's `walk()` calls and `Line`s built per replayed
call (`replay.py` `WALKS`: the mean, per tool, and the calls that walked most), the command words of the replayed
calls' shell text that no tool row names (`replay.py` `commands`: how often, how many distinct, the most frequent),
and how well each run matches the archived results. The walk and command-word counts are measures, never a difference:
no count makes a comparison unclean. It goes to FILE, or to stdout without --report; with --report stdout gets the
summary. Exit status 1 when the comparison is not clean: a changed verdict, a harness error, no replayed call,
different calls in the two runs, a source tree that changed while a run read it; with --identical also any difference
of result text or effects (OLD vs OLD: determinism). Needs no magi import.

The source files that differ between the runs are those of `src/` whose content differs, or that one run has and the
other lacks. A file only the second run's code root has counts when git lists it there (`git ls-files --cached --others
--exclude-standard`: tracked, or untracked and not ignored), so ignored build output (the web client's `node_modules`)
is no difference; a code root that is no git work tree (OLD's `git archive`) holds tracked files only."""
from __future__ import annotations

import argparse
import collections
import json
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

SHOW = 300                # characters of a text or argument list shown
SOURCE_LIST = 20          # source files named
MAX_LISTED = 40           # same-verdict differences listed
HEAVIEST = 10             # calls listed by their walk() calls
UNROWED_LISTED = 20       # command words no row names, listed by how often they stand
WALK_COUNTS = ("walk", "lines", "pod_walk", "pod_lines")     # replay.py `WALKS`


def record_key(r: dict) -> tuple:
    """A replayed call's identity in a run; a call that is no part of a batch has part 0."""
    return r["eng"], r["transcript"], r["index"], r.get("part", 0)


def load(path: Path) -> tuple[dict, dict[tuple, dict]]:
    meta, rows = {}, {}
    with path.open(encoding="utf-8") as f:
        for line in f:
            r = json.loads(line)
            if "meta" in r:
                meta = r["meta"]
            else:
                rows[record_key(r)] = r
    return meta, rows


def skipped(r: dict) -> bool:
    return r["verdict"].startswith("SKIPPED")


def harness_error(r: dict) -> bool:
    return r["verdict"].startswith("HARNESS-ERROR")


def skip_reason(r: dict) -> str:
    return r["verdict"][len("SKIPPED "):]


def short_reason(reason: str) -> str:
    for start, short in (("no scope check; the result is pod state", "pod state"),
                         ("no scope check; needs the live ledger", "ledger"),
                         ("no scope check, no pane state", "display"), ("tool not served", "not served")):
        if reason.startswith(start):
            return short
    return reason


def refusal_class(x: str) -> str:
    """REFUSED or `not`; the runner's own schema failure counts as a refusal."""
    return "REFUSED" if x in ("REFUSED", "RUNNER") else "not"


def head(text: str, n: int = SHOW) -> str:
    text = text.replace("\n", "\\n")
    return text if len(text) <= n else text[:n] + "…"


def where(r: dict) -> str:
    part = f" command {r['part']}" if r.get("part") else ""
    return f"{r['eng'].split('@')[0]} {r['transcript'].rsplit('-', 5)[0]} #{r['index']}{part} (line {r['line']})"


def describe(side: str, m: dict) -> str:
    return f"{side}: {m.get('label')}  pane={m.get('pane')}" + ("  (SOURCE CHANGED DURING THE RUN)" if m.get("moved") else "")


def left_out(m: dict) -> str:
    """The gate events a run's seeding left out, summed over its engagements."""
    total = sum(map(collections.Counter, m.get("left_out", {}).values()), collections.Counter[str]())
    return f"{total.total()}" + (f" ({', '.join(f'{k} {n}' for k, n in sorted(total.items()))})" if total else "")


def fidelity(label: str, rows: dict) -> list[str]:
    rep = [r for r in rows.values() if not skipped(r) and r["recorded"] != "none"]
    match = [r for r in rep if refusal_class(r["recorded"]) == refusal_class(r["verdict"])]
    to_not = [r for r in rep if refusal_class(r["recorded"]) == "REFUSED" and refusal_class(r["verdict"]) == "not"]
    to_ref = [r for r in rep if refusal_class(r["recorded"]) == "not" and refusal_class(r["verdict"]) == "REFUSED"]
    out = [(f"fidelity {label}: {len(match)}/{len(rep)} replay verdicts match the archived result "
            f"({100 * len(match) / max(len(rep), 1):.1f}%, REFUSED vs not; the runner's own 'Validation failed for tool' "
            f"counts as REFUSED); archived REFUSED, replay not: {len(to_not)}; archived not, replay REFUSED: {len(to_ref)}")]
    conf = collections.Counter((r["recorded"], r["verdict"]) for r in rep)
    out.append("  archived -> replay: " + ", ".join(f"{a}->{b} {n}" for (a, b), n in sorted(conf.items())))
    return out


def walk_means(rows: dict, keys: list[tuple]) -> dict[str, float] | None:
    """The mean of each count of `WALKS` over the replayed calls `keys`; None when the run counted none. A call that ran
    no tool counts 0."""
    if not any("walks" in rows[k] for k in keys):
        return None
    return {name: sum(rows[k].get("walks", {}).get(name, 0) for k in keys) / len(keys) for name in WALK_COUNTS}


def walks_said(means: dict[str, float] | None) -> str:
    if means is None:
        return "not counted"
    return (f"{means['walk']:.1f} walk() calls, {means['lines']:.1f} Lines built (the fake pod's own "
            f"{means['pod_walk']:.1f}, {means['pod_lines']:.1f})")


def unrowed(rows: dict, keys: list[tuple]) -> tuple[int, collections.Counter[str]] | None:
    """(command words of the calls `keys` that name a program, how often each stands that no tool row names); None when
    the run counted none."""
    if not any("commands" in rows[k] for k in keys):
        return None
    named, words = 0, collections.Counter[str]()
    for k in keys:
        if (c := rows[k].get("commands")) is not None:
            named += c["named"]
            words.update(c["unrowed"])
    return named, words


def unrowed_said(got: tuple[int, collections.Counter[str]] | None) -> str:
    if got is None:
        return "command words no tool row names: not counted"
    named, words = got
    n = words.total()
    return f"command words no tool row names: {n} of {named} ({100 * n / max(named, 1):.1f}%), {len(words)} distinct"


def unread_said(rows: dict, keys: list[tuple]) -> str:
    """How many of the calls `keys` that passed contact a destination their line does not spell."""
    passed = [rows[k]["unread"] for k in keys if "unread" in rows[k]]
    return f"lines passed with a destination not read: {f'{sum(passed)} of {len(passed)}' if passed else 'not counted'}"


def mismatches(rows: dict) -> list[str]:
    out = []
    for r in rows.values():
        if skipped(r) or r["recorded"] == "none" or refusal_class(r["recorded"]) == refusal_class(r["verdict"]):
            continue
        out.append(f"  {where(r)} {r['tool']}: archived {r['recorded']} -> replay {r['verdict']}\n"
                   f"      archived: {head(r['recorded_head'], 150)}\n      replay:   {head(r['result'], 150)}")
    return out


def listed_sources(code_root: str | None) -> set[str] | None:
    """The files git lists below `code_root`/src, ignored ones left out, as paths below src; None when `code_root` is no
    git work tree."""
    if not code_root:
        return None
    run = subprocess.run(["git", "-C", code_root, "ls-files", "-z", "--cached", "--others", "--exclude-standard",
                          "--", "src"], capture_output=True, check=False)
    if run.returncode != 0:
        return None
    return {p.removeprefix("src/") for p in run.stdout.decode().split("\0") if p}


@dataclass
class Comparison:
    old_meta: dict
    new_meta: dict
    old: dict[tuple, dict]
    new: dict[tuple, dict]

    def __post_init__(self) -> None:
        self.keys = sorted(set(self.old) & set(self.new))
        self.changed: list[tuple[dict, dict]] = []
        self.text_only: list[tuple[dict, dict]] = []
        self.effect_only: list[tuple[dict, dict]] = []
        for k in self.keys:
            a, b = self.old[k], self.new[k]
            if a["verdict"] != b["verdict"]:
                self.changed.append((a, b))
            elif skipped(a):
                continue
            elif a["result_sha"] != b["result_sha"]:
                self.text_only.append((a, b))
            elif a["effects"] != b["effects"] or a.get("pane") != b.get("pane"):
                self.effect_only.append((a, b))
        self.replayed = [k for k in self.keys if not skipped(self.old[k])]
        self.harness = [k for k in self.keys if harness_error(self.old[k]) or harness_error(self.new[k])]
        a, b = self.old_meta.get("sources", {}), self.new_meta.get("sources", {})
        listed = listed_sources(self.new_meta.get("code_root"))
        self.sources = sorted(f for f in a.keys() | b.keys()
                              if a.get(f) != b.get(f) and (f in a or listed is None or f in listed))

    def problems(self, identical: bool) -> list[str]:
        out = []
        if self.changed:
            out.append(f"{len(self.changed)} verdict(s) changed")
        if self.harness:
            out.append(f"{len(self.harness)} call(s) the fake pod could not answer (harness errors): not replayed")
        if not self.replayed:
            out.append("no call was replayed")
        if set(self.old) != set(self.new):
            out.append(f"the runs hold different calls (OLD {len(self.old)}, NEW {len(self.new)})")
        if any(m.get("moved") for m in (self.old_meta, self.new_meta)):
            out.append("a source tree changed while a run read it")
        if identical and (self.text_only or self.effect_only):
            out.append(f"{len(self.text_only)} result text(s) and {len(self.effect_only)} effect(s) differ")
        return out

    def summary(self) -> str:
        return (f"changed {len(self.changed)}  (of {len(self.replayed)} replayed calls; same verdict, result text "
                f"differs {len(self.text_only)}, effects differ {len(self.effect_only)}; harness errors "
                f"{len(self.harness)})")

    def walks_line(self) -> str:
        return "walks per replayed call (mean): " + "; ".join(
            f"{side} {walks_said(walk_means(rows, self.replayed))}" for side, rows in (("OLD", self.old), ("NEW", self.new)))

    def unrowed(self) -> tuple[int, collections.Counter[str]] | None:
        """The command words no row names. Either run will do: both read them with the replay checkout's own walk and
        rows, whatever their code root."""
        got = unrowed(self.new, self.replayed)
        return got if got is not None else unrowed(self.old, self.replayed)

    def left_out_line(self) -> str:
        return f"gate events the seeded ledger refused: OLD {left_out(self.old_meta)}; NEW {left_out(self.new_meta)}"

    def sources_line(self) -> str:
        if not self.sources:
            return "no source file differs between OLD and NEW: the same code, nothing is compared"
        shown = ", ".join(self.sources[:SOURCE_LIST]) + (" …" if len(self.sources) > SOURCE_LIST else "")
        return f"{len(self.sources)} source file(s) differ between OLD and NEW: {shown}"


def report(cmp: Comparison) -> list[str]:
    out: list[str] = []
    say = out.append
    old, new = cmp.old, cmp.new
    say(describe("OLD", cmp.old_meta))
    say(describe("NEW", cmp.new_meta))
    say(cmp.sources_line())
    say(cmp.left_out_line())
    if unassigned := cmp.old_meta.get("unassigned"):
        say(f"{len(unassigned)} reviewer session(s) replayed with no review assignment (the archive does not give it; "
            f"their `verdict` calls are refused): " + ", ".join(unassigned[:SOURCE_LIST])
            + (" …" if len(unassigned) > SOURCE_LIST else ""))
    if set(old) != set(new):
        say(f"WARNING: the runs do not hold the same calls (OLD {len(old)}, NEW {len(new)}; "
            f"only in OLD {len(set(old) - set(new))}, only in NEW {len(set(new) - set(old))})")
    say("")
    say(f"total {len(cmp.keys)} calls, replayed {len(cmp.replayed)}, skipped {len(cmp.keys) - len(cmp.replayed)}")
    say(f"changed {len(cmp.changed)}")
    say(f"same verdict, different result text: {len(cmp.text_only)}")
    say(f"same verdict and text, different effects (pod/display/pane): {len(cmp.effect_only)}")

    say("")
    say(f"{'tool':18}{'total':>7}{'replayed':>10}{'skipped':>9}{'changed':>9}{'text-only':>11}{'effects':>9}"
        f"{'harness-err':>13}  skip reasons")
    tot: collections.Counter = collections.Counter()
    harness_keys = set(cmp.harness)
    for t in sorted({old[k]["tool"] for k in cmp.keys}):
        ks = [k for k in cmp.keys if old[k]["tool"] == t]
        rep = [k for k in ks if not skipped(old[k])]
        ch, tx, ef = (sum(1 for a, _ in pairs if a["tool"] == t) for pairs in (cmp.changed, cmp.text_only, cmp.effect_only))
        he = sum(1 for k in ks if k in harness_keys)
        why = collections.Counter(short_reason(skip_reason(old[k])) for k in ks if skipped(old[k]))
        say(f"{t:18}{len(ks):>7}{len(rep):>10}{len(ks) - len(rep):>9}{ch:>9}{tx:>11}{ef:>9}{he:>13}  "
            + ", ".join(f"{r} {n}" for r, n in why.most_common()))
        for name, v in zip(("total", "replayed", "skipped", "changed", "text", "effects", "he"),
                           (len(ks), len(rep), len(ks) - len(rep), ch, tx, ef, he), strict=True):
            tot[name] += v
    say(f"{'ALL':18}{tot['total']:>7}{tot['replayed']:>10}{tot['skipped']:>9}{tot['changed']:>9}{tot['text']:>11}"
        f"{tot['effects']:>9}{tot['he']:>13}")

    say("\nskipped, by reason (OLD run):")
    reasons: dict[str, dict[str, int]] = collections.defaultdict(lambda: collections.defaultdict(int))
    for k in cmp.keys:
        if skipped(old[k]):
            reasons[skip_reason(old[k])][old[k]["tool"]] += 1
    for reason, per in sorted(reasons.items(), key=lambda kv: -sum(kv[1].values())):
        say(f"  {sum(per.values()):5}  {reason}")
        say("         " + ", ".join(f"{t} {n}" for t, n in sorted(per.items(), key=lambda kv: -kv[1])))

    say(f"\n=== changed calls: {len(cmp.changed)} ===")
    for a, b in cmp.changed:
        say(f"- {where(a)}  tool {a['tool']}\n    args: {head(json.dumps(a['args'], ensure_ascii=False), 400)}\n"
            f"    OLD {a['verdict']}: {head(a['result'], 200)}\n    NEW {b['verdict']}: {head(b['result'], 200)}")

    say(f"\n=== same verdict, different result text: {len(cmp.text_only)} ===")
    groups: dict[tuple, list] = {}
    for a, b in cmp.text_only:
        key = (a["tool"], a["verdict"], re.sub(r"\d+", "N", a["result"][:90]), re.sub(r"\d+", "N", b["result"][:90]))
        groups.setdefault(key, []).append((a, b))
    for (tool, verdict, _, _), items in sorted(groups.items(), key=lambda kv: -len(kv[1]))[:MAX_LISTED]:
        a, b = items[0]
        say(f"- {len(items)} x {tool} ({verdict}), e.g. {where(a)}\n"
            f"    args: {head(json.dumps(a['args'], ensure_ascii=False), 300)}\n"
            f"    OLD: {head(a['result'], 220)}\n    NEW: {head(b['result'], 220)}")

    say(f"\n=== same verdict and text, different effects: {len(cmp.effect_only)} ===")
    for a, b in cmp.effect_only[:MAX_LISTED]:
        say(f"- {where(a)}  tool {a['tool']}\n    args: {head(json.dumps(a['args'], ensure_ascii=False), 300)}\n"
            f"    OLD effects {head(json.dumps(a['effects'], ensure_ascii=False), 300)} pane {a.get('pane')}\n"
            f"    NEW effects {head(json.dumps(b['effects'], ensure_ascii=False), 300)} pane {b.get('pane')}")

    say(f"\n=== {cmp.walks_line()} ===")
    say(f"{'tool':18}{'replayed':>10}{'OLD walk':>10}{'OLD Line':>10}{'NEW walk':>10}{'NEW Line':>10}")
    for t in sorted({old[k]["tool"] for k in cmp.replayed}):
        ks = [k for k in cmp.replayed if old[k]["tool"] == t]
        means = [walk_means(rows, ks) for rows in (old, new)]
        say(f"{t:18}{len(ks):>10}" + "".join(
            f"{'n/a':>10}" if m is None else f"{m[c]:>10.1f}" for m in means for c in ("walk", "lines")))
    # only a call NEW measured is ranked; a side that counted none is shown as not counted, never as 0
    heaviest = sorted((k for k in cmp.replayed if "walks" in new[k]), key=lambda k: -new[k]["walks"]["walk"])[:HEAVIEST]
    for k in heaviest:
        sides = [f"{side} {r['walks'].get('walk', 0)} walk() {r['walks'].get('lines', 0)} Line" if "walks" in r
                 else f"{side} not counted" for side, r in (("OLD", old[k]), ("NEW", new[k]))]
        say(f"- {where(old[k])}  tool {old[k]['tool']}: {', '.join(sides)}\n"
            f"    args: {head(json.dumps(old[k]['args'], ensure_ascii=False), 200)}")

    got = cmp.unrowed()
    say(f"\n=== {unrowed_said(got)} ===")
    if got is not None:
        say(", ".join(f"{w} {n}" for w, n in got[1].most_common(UNROWED_LISTED)) or "none")

    say(unread_said(new, cmp.replayed))

    say(f"\n=== harness errors: {len(cmp.harness)} ===")
    for k in cmp.harness[:MAX_LISTED]:
        for side, r in (("OLD", old[k]), ("NEW", new[k])):
            if harness_error(r):
                say(f"- {where(r)} {r['tool']} {side} {r['verdict']}: {head(r['result'], 200)}")
                for line in r.get("trace", [])[-6:]:
                    say(f"      {line}")

    say("")
    for label, rows in (("OLD", old), ("NEW", new)):
        out.extend(fidelity(label, rows))
    say("\nOLD replay vs archived result, mismatches:")
    lines = mismatches(old)
    say("\n".join(lines) if lines else "  none")
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("old", type=Path)
    ap.add_argument("new", type=Path)
    ap.add_argument("--report", type=Path, help="write the report here; stdout gets the summary")
    ap.add_argument("--identical", action="store_true", help="a difference of result text or effects is a problem too")
    args = ap.parse_args()
    old_meta, old = load(args.old)
    new_meta, new = load(args.new)
    cmp = Comparison(old_meta, new_meta, old, new)
    problems = cmp.problems(args.identical)
    verdict = "NOT CLEAN: " + "; ".join(problems) if problems else "clean"
    text = "\n".join([*report(cmp), "", verdict]) + "\n"
    if args.report is None:
        sys.stdout.write(text)
    else:
        args.report.write_text(text, encoding="utf-8")
        print(cmp.summary())
        if not args.identical:
            print(cmp.sources_line())
            print(cmp.left_out_line())
        print(cmp.walks_line())
        print(unrowed_said(cmp.unrowed()))
        if problems:
            print(verdict)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
