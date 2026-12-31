"""The PoC guards: what a worker may do with what a cve session fetched (`loot/pocs/`, the quarantine) and with what is built
from it (`builds/<CVE-id>/`). docs/architecture/worker-tools.md (The PoC guards) tells the rules for the roles.

- A quarantine file is run by nobody, nor given to a tool that acts on it. A path is judged by what the line names
  (`check_quarantine`) and by where the pod resolves it (`check_resolved`).
- A build runs for a handler alone, behind an approved gate whose `build` fact names its CVE (`_check_build_run`). A gate whose
  step alone names the CVE counts for nothing. Writing and compiling there is free.
- A cve session has no exec. Its `write_file` lands only in a CVE's quarantine directory (`write_target`), and each write there
  first passes `CVE_GUARD` on the pod.

The guards stop a model that runs or copies such a file by mistake, not one that hides the run in another program
(`python -c`), or copies another way (`cat >`, `dd`, `tar`) or through a link that the line does not name."""
from __future__ import annotations

import posixpath
import secrets
import shlex
from collections.abc import Iterable
from typing import TYPE_CHECKING

from magi.config import schema
from magi.engagement.pochashes import CVE_RE, normal_cve, poc_hashes
from magi.exec.extract import Enters
from magi.exec.extract.files import Ways, copied_sources
from magi.exec.extract.walk import Line
from magi.exec.service import ExecError, ExecService
from magi.state import gate_ask as GA
from magi.state import gates as GT
from magi.state.cve import POC_DIR

from .podpath import UNDER
from .refusal import ToolRefused

if TYPE_CHECKING:
    from .calltext import Shell

WORKSPACE = "/workspace"
QUARANTINE = posixpath.join(WORKSPACE, POC_DIR)          # what a cve session fetched: untrusted, never run
_POC_PARTS = tuple(POC_DIR.split("/"))
_BUILD_DIR = "builds"
_BUILDS = posixpath.join(WORKSPACE, _BUILD_DIR)          # what is built from a PoC: run only behind its CVE's gate
# The modes of `files.run_files` that run a build; "unreadable" is a script named through an expansion, "all" a tool's whole
# input. A path-shaped argument ("auto": a compiler's source, a copy's destination) is no run.
_BUILD_RUNS = frozenset({"exec", "shell", "code", "all", "unreadable", "binary"})
_BEST_EFFORT = ("These guards are best effort: they stop running a fetched PoC or an ungated build by mistake, not a "
                "run hidden inside another program (python -c, perl -e) — never reshape a command to get past them; "
                "every line is still scope-checked.")
# A shell fragment for a script that opens with `podpath.UNDER`: sets $r to where $f resolves (nothing of it need exist) and $q
# to "Q" for the quarantine, "B:<dir>" for builds/<dir>/ (<dir> "" for none or for no plain name), "" elsewhere.
RESOLVED_PLACE = (f'if at_or_under {QUARANTINE} "$f" -m; then q=Q; elif below {_BUILDS} "$r"; then '
                  f'b=${{r#{_BUILDS}/}}; case $b in */*) b=${{b%%/*}}; case $b in *[!A-Za-z0-9-]*) b=;; esac; q=B:$b;; '
                  '*) q=B:;; esac; else q=; fi')


def _run_refusal(path: str) -> str:
    return (f"{path} is in the PoC quarantine ({POC_DIR}/): a fetched file is untrusted evidence, never run, sourced, "
            f"built or fed to a tool where it lies. Copy it into {_BUILD_DIR}/<CVE-id>/ (cp, install, rsync or mv: a "
            "copy goes only while its sha256 is the one the harness recorded when it fetched it): the generator builds "
            "there, and the handler runs the build only after an approved `state-change` or `destructive` gate whose "
            f"`build` names the CVE. {_BEST_EFFORT}")


def _names_quarantine(path: str, at: str | None) -> bool:
    """Whether `path` names a `loot/pocs/` directory anywhere, or lies in the quarantine from directory `at` (None: not
    known)."""
    p = posixpath.normpath(path)
    parts = p.split("/")
    if any(tuple(parts[k:k + len(_POC_PARTS)]) == _POC_PARTS for k in range(len(parts))):
        return True
    if p.startswith("/"):
        full = p
    elif at is not None and not p.startswith("~"):
        full = posixpath.normpath(posixpath.join(at, p))
    else:
        return False
    return full == QUARANTINE or full.startswith(QUARANTINE + "/")


def _in_cve_dir(full: str) -> bool:
    """Whether normalised absolute `full` is at or below a `loot/pocs/<CVE-id>/` directory."""
    return full.startswith(QUARANTINE + "/") and bool(CVE_RE.fullmatch(full[len(QUARANTINE) + 1:].split("/")[0]))


def _names_build(path: str, at: str | None) -> str | None:
    """The CVE id, in upper case, of the `builds/<CVE-id>/` directory that `path` names anywhere or lies in from directory
    `at` (None: not known). "" for a path in `builds/` outside one, None for no build."""
    p = posixpath.normpath(path)
    parts = p.split("/")
    for k in range(len(parts) - 1):
        if parts[k] == _BUILD_DIR and (cve := normal_cve(parts[k + 1])):
            return cve
    if p.startswith("/"):
        full = p
    elif at is not None and not p.startswith("~"):
        full = posixpath.normpath(posixpath.join(at, p))
    else:
        return None
    if not full.startswith(_BUILDS + "/"):
        return None
    return normal_cve(full[len(_BUILDS) + 1:].split("/")[0]) or ""


def check_quarantine(ctx, files: Ways, at: str | None) -> None:
    """Refuse a line by its run files (`files.run_files`) as it names them: a quarantine file, and a build it runs that
    `_check_build_run` refuses. `at`: the directory the line starts in, None where the call does not give it."""
    for path in files:
        if _names_quarantine(path, at):
            raise ToolRefused(_run_refusal(path))
    for path, hows in files.items():
        if not _BUILD_RUNS.isdisjoint(hows) and (cve := _names_build(path, at)) is not None:
            _check_build_run(ctx, path, cve)


def check_line(ctx, shell: Shell, commands: list[tuple[Ways, Line]], *, at: str | None = None,
               readings: tuple[Enters | None, ...] = (None,)) -> None:
    """Refuse a line of `shell` by the run files of its commands and by what they copy out of the quarantine, its `cd`s
    read each way of `readings`. `at`: as for `check_quarantine`."""
    copies: list[str] = []
    for files, line in commands:
        check_quarantine(ctx, files, at)
        for e in readings:
            copies += [p for p in quarantine_copies(line, at, e) if p not in copies]
    _check_copies(ctx, shell, copies)


def build_run(hows: Iterable[str], place: str) -> str | None:
    """The CVE id, in upper case, of the build that a run file is of where `hows` run it, by where the pod resolved it (`place`: its
    `RESOLVED_PLACE`); "" for a file in `builds/` outside one, None for no run of a build."""
    return normal_cve(place[2:]) or "" if place.startswith("B:") and not _BUILD_RUNS.isdisjoint(hows) else None


def check_resolved(ctx, files: Ways, places: dict[str, str]) -> None:
    """`check_quarantine` by where the pod resolved each run file, symlinks followed (`places`: its `RESOLVED_PLACE`)."""
    if poc := next((p for p in files if places[p] == "Q"), None):
        raise ToolRefused(_run_refusal(poc))
    for path, hows in files.items():
        if (cve := build_run(hows, places[path])) is not None:
            _check_build_run(ctx, path, cve)


def _build_decision(ctx, cve: str) -> GA.Word | None:
    """The decision on the build of `cve` (upper case) that stands on the session's host, closed gates included; None when
    there is none or the session has no row."""
    if not (si := ctx.scope_item):
        return None
    return GT.recorded(ctx.store, lambda h: GA.stands(h, GA.BUILD, cve, si))


def _check_build_run(ctx, path: str, cve: str) -> None:
    """Refuse running build `path` (`cve`: as `_names_build` gives it) unless a handler runs it from its CVE's directory
    and an approval of that build stands."""
    if ctx.role == "generator":
        raise ToolRefused(f"{path} is in {_BUILD_DIR}/: the generator builds there and never runs a build — hand back "
                          f"its path and how it runs; the handler runs it behind its gate. {_BEST_EFFORT}")
    if ctx.role != "handler":
        raise ToolRefused(f"{path} is in {_BUILD_DIR}/: a {ctx.role} session never runs a build; the handler runs it "
                          f"behind its gate. {_BEST_EFFORT}")
    if not cve:
        raise ToolRefused(f"{path} is in {_BUILD_DIR}/ outside a {_BUILD_DIR}/<CVE-id>/ directory: a build runs only "
                          f"from its CVE's directory (CVE-YYYY-NNNN), behind that CVE's gate. {_BEST_EFFORT}")
    word = _build_decision(ctx, cve)
    # a build changes the target, whichever gate it was approved by
    if why := ctx.refused({"kind": "state-change"}) or word is not None and ctx.refused({"kind": word.kind}):
        raise ToolRefused(f"{path} is a build of {cve}: {why}")
    if word is not None and word.status == "denied":
        raise ToolRefused(f"{path} is a build of {cve} ({_BUILD_DIR}/{cve}/): {word.by} denied that build on this "
                          f"host — it does not run here and no gate opens for it. {_BEST_EFFORT}")
    if word is None:
        raise ToolRefused(
            f"{path} is a build of {cve} ({_BUILD_DIR}/{cve}/): it runs only once a gate for it on this host is "
            f"approved. Ask with gate_request(kind=\"state-change\", or \"destructive\" when the vetting says it "
            f"deletes, overwrites or crashes; build=\"{cve}\"; next_step quoting the vetting summary of its CVE "
            "fact) and follow its reply (rules/core.md §2): run it once approved; later runs need no new gate. A pending "
            "or denied gate, one whose build names another CVE or is on another host, and one whose step alone names "
            f"the CVE do not count. {_BEST_EFFORT}")


def _read_quarantine_hashes(ex, paths: list[str], cwd: str) -> list[tuple[str, str]]:
    """(path relative to QUARANTINE, sha256) of each quarantine file that `paths` lead to from `cwd`, a shell expression. The
    digest is "-" for what is no regular file or is missing, and for a path there that a link leads out of it."""
    sentinel = f"__MAGI_POC_HASH_{secrets.token_hex(8)}__"   # per call: a file name cannot spoof the marker
    each = (f'for e in "$@"; do if [ -L "$e" ] || [ ! -f "$e" ]; then h=-; else h=$(sha256sum < "$e") && '
            f'h=${{h%% *}} || h=-; fi; printf "%s%s %s\\n" {sentinel} "$h" "${{e#{QUARANTINE}/}}"; done')
    # a directory stands for every file under it, and one that holds the quarantine for all of the quarantine
    script = (f'{UNDER}p={shlex.quote(each)}; s=0; cd {cwd} 2>/dev/null || cd {WORKSPACE}; for f in "$@"; do '
              f'case $f in "~/"*) f="$HOME/${{f#"~/"}}";; esac; under {QUARANTINE} "$f" -m; case $? in 0) w=$r;; '
              f'2) s=1; continue;; *) d=${{r%/}}/; case {QUARANTINE}/ in "$d"*) w={QUARANTINE}; [ -d "$w" ] || continue;; '
              f'*) l=$(realpath -m -s -- "$f" 2>/dev/null); below {QUARANTINE} "$l" && '
              f'printf "%s- %s\\n" {sentinel} "${{l#{QUARANTINE}/}}"; continue;; esac;; esac; '
              f'if [ -d "$w" ]; then find "$w" ! -type d -exec sh -c "$p" sh {{}} + || s=1; else sh -c "$p" sh "$w" '
              f'|| s=1; fi; done; exit $s')
    try:
        code, out, err = ex.sh(script, args=paths)
    except ExecError as e:
        code, out, err = -1, "", str(e)
    if code != 0:
        raise ToolRefused(f"not run: the files it copies ({', '.join(paths)}) could not be hashed to check them "
                          f"({(err or out).strip()[-200:] or f'exit {code}'}) — retry") from None
    found = []
    for part in out.split(sentinel)[1:]:
        digest, _, rel = part.removesuffix("\n").partition(" ")
        found.append((rel, digest))
    return found


def quarantine_copies(line: Line, at: str | None, enters: Enters | None = None) -> list[str]:
    """The sources `line` copies or moves that, as it names them, may be in the quarantine or hold it. `at`: the directory
    the line starts in, the workspace for None; `enters`: how its own `cd`s go."""
    base = WORKSPACE if at is None else at
    out = []
    for src in copied_sources(line, enters=enters) or []:
        full = posixpath.normpath(posixpath.join(base, src))
        if _names_quarantine(src, base) or (not src.startswith("~") and QUARANTINE.startswith(full.rstrip("/") + "/")):
            out.append(src)
    return out


def _check_copies(ctx, shell: Shell, sources: list[str]) -> None:
    """Refuse to copy a quarantine file unless it has the sha256 that the harness recorded when it fetched it. The pod's
    SHA256SUMS is never read: a worker can rewrite it."""
    if not sources:
        return
    recorded: dict[str, dict[str, str]] = {}
    bad: list[str] = []
    for rel, digest in _read_quarantine_hashes(shell.ex, sources, shell.cwd):
        if digest == "-" and shell.elsewhere():         # the file is the other machine's
            continue
        cve, _, inner = rel.partition("/")
        cve_id = normal_cve(cve)
        if cve_id is not None and cve_id not in recorded:
            recorded[cve_id] = poc_hashes(ctx.eng_dir, cve_id) if ctx.eng_dir is not None else {}
        want = recorded[cve_id].get(inner) if cve_id is not None else None
        if digest == "-":
            bad.append(f"{POC_DIR}/{rel} is no regular file (missing, a link or a special file)")
        elif cve_id is None:
            bad.append(f"{POC_DIR}/{rel} lies outside a {POC_DIR}/<CVE-id>/ directory")
        elif want is None:
            bad.append(f"{POC_DIR}/{rel} has no sha256 the harness recorded")
        elif digest != want:
            bad.append(f"{POC_DIR}/{rel} has sha256 {digest[:16]}…, not the {want[:16]}… the harness recorded when it "
                       "fetched it: it changed since")
    if bad:
        raise ToolRefused(f"not run: a copy out of the PoC quarantine goes only for a file whose sha256 is the one the "
                          f"harness recorded when poc_fetch/poc_unpack wrote it (the pod's SHA256SUMS is not read); "
                          f"{'; '.join(bad[:5])}{f' (+{len(bad) - 5} more)' if len(bad) > 5 else ''}. Copy only "
                          "what the cve helper fetched, unchanged, or hand back what changed. " + _BEST_EFFORT)


# `cve_guard DIR PATH`, run on the pod before a cve session writes PATH: 0 only when neither is a symbolic link, DIR resolves
# to itself and PATH below it. An existing PATH needs a name there: one of newlines alone resolves as `DIR/`.
_CVE_DIR_EXIT, _CVE_LINK_EXIT, _CVE_AWAY_EXIT = 90, 91, 92
CVE_GUARD = UNDER + f"""cve_guard() {{
  {{ [ ! -L "$1" ] && [ "$(realpath -m -- "$1")" = "$1" ]; }} || return {_CVE_DIR_EXIT}
  [ ! -L "$2" ] || return {_CVE_LINK_EXIT}
  at_or_under "$1" "${{2%/*}}" -m || return {_CVE_AWAY_EXIT}
  if [ -e "$2" ]; then
    under "$1" "$2" -m && [ "$r" != "$1/" ] || return {_CVE_AWAY_EXIT}
  fi
}}"""
CVE_CHECK = CVE_GUARD + '\ncve_guard "$1" "$2"'
_RESOLVED_RULE = (f"a write into the PoC quarantine lands only in its {POC_DIR}/<CVE-id>/ directory as the pod resolves "
                  "it, never through a symbolic link")


def cve_refusal(code: int, cve_dir: str, path: str) -> str | None:
    """The refusal that exit `code` of `cve_guard` stands for; None for any other exit."""
    why = {_CVE_DIR_EXIT: f"{cve_dir} is a symbolic link or resolves elsewhere. Nothing was written",
           _CVE_LINK_EXIT: f"{path} is a symbolic link. Nothing was written",
           _CVE_AWAY_EXIT: f"{path} resolves outside {cve_dir}/. Nothing was written"}.get(code)
    return f"{_RESOLVED_RULE}: {why}." if why else None


def check_cve_destination(ex: ExecService, path: str) -> None:
    """Refuse writing `path` (normalised, absolute, in a `loot/pocs/<CVE-id>/` directory) unless the pod resolves it there.
    A check that cannot run fails the call."""
    cve_dir = posixpath.join(QUARANTINE, path[len(QUARANTINE) + 1:].split("/")[0])
    code, _out, err = ex.sh(CVE_CHECK, args=[cve_dir, path])
    if why := cve_refusal(code, cve_dir, path):
        raise ToolRefused(why)
    if code != 0:
        raise ExecError(f"cannot check {path} on the pod: {err.strip()[-200:] or f'exit {code}'}")


def write_target(ctx, path: str) -> str:
    """The path that a file tool's write to `path` lands on. A session of an advisory role writes only in a
    `loot/pocs/<CVE-id>/` directory, the id in upper case, once the pod resolves the path there."""
    if ctx.role not in schema.roles("advisory"):
        return path
    full = posixpath.normpath(posixpath.join(WORKSPACE, path))
    if not _in_cve_dir(full):
        raise ToolRefused(f"a {ctx.role} session writes files only into the PoC quarantine, {POC_DIR}/<CVE-id>/ (CVE-YYYY-"
                          f"NNNN, one directory per CVE: {POC_DIR}/CVE-2021-41773/poc.py): {path} is outside it")
    cve, *rest = full[len(QUARANTINE) + 1:].split("/")
    target = "/".join([QUARANTINE, cve.upper(), *rest])
    check_cve_destination(ctx.exec, target)
    return target
