"""The checks of the text a worker tool sends to the pod (`docs/architecture/worker-tools.md`, "Checks before a call
runs"). The table at the end gives, for each `Kind` of text, the checks it passes, in order, and why it leaves the others;
a `Use` names those a text leaves for what the call does with it. `passes` runs them.

- Without a scope no destination, no configuration and no file's content is checked.
- A file is checked as it is written when it is a script or a configuration a tool reads by its name or place. What a tool
  reads only where a line feeds it is noted; any other file contacts nothing.
- A run file is read before the line runs, from every directory the line's changes may leave it in (`_Chdirs`). One named
  through an expansion is not read, nor is the pod image's own (`_image_files`).
- Where a quote is left open, the files a text names are read up to that word (`Line.closed`), its destinations to the end.
- A host in a variable is checked as the values traced to it; one with none names no destination and passes. A script's
  positionals come from the line that runs it."""
from __future__ import annotations

import functools
import posixpath
import re
import secrets
import shlex
from collections.abc import Callable, Collection, Iterable, Mapping
from dataclasses import dataclass, field
from functools import cached_property
from types import ModuleType
from typing import Literal, NamedTuple, cast

from magi.exec.extract import (
    ARGS_LATER,
    CHANGES_READ,
    UNSPELLED,
    Enters,
    Env,
    HereDoc,
    combinations,
    destinations,
    readable,
    unspelled,
)
from magi.exec.extract.files import (
    Ways,
    config_writes,
    copied_sources,
    each_write,
    join_ways,
    run_files,
    script_envs,
    written_paths,
)
from magi.exec.extract.resolve import language, row
from magi.exec.extract.tables import SCRIPT_RUNNERS, Reader
from magi.exec.extract.walk import Line, walk
from magi.exec.scope import Assessment
from magi.exec.service import ExecError, ExecService, PartialLine
from magi.yamlio import undescribed

from . import (
    actguard,
    bruteguard,
    credguard,
    deleteguard,
    killguard,
    loginguard,
    noiseguard,
    place,
    pocguard,
    reconguard,
)
from .calltext import RUN, CallText, Check, Handed, Kind, Shell, Use, on_display
from .podpath import UNDER
from .refusal import ToolRefused

# Interpreted scripts and sources a tool compiles and runs (a shell script's is a shell's name: `resolve.language`).
_SCRIPT_EXTS = frozenset({"py", "pyw", "pl", "pm", "rb", "php", "ps1", "psm1", "bat", "cmd", "vbs",
                          "js", "mjs", "cjs", "ts", "lua", "tcl", "exp", "expect", "awk", "nse", "r",
                          "c", "cc", "cpp", "cs", "go", "rs", "java", "kt", "swift"})
# `#!` programs that run the next word of the line as the interpreter.
_SHEBANG_LAUNCHERS = frozenset({"env", "busybox", "toybox"})
_CONFIG_EXTS = frozenset({"conf", "cfg", "cnf", "ini", "toml", "yaml", "yml", "ovpn", "rc"})
# The configurations a tool reads by their name, unnamed on the line that runs it (from the directory it runs in, the
# home or /etc/).
_CONFIG_NAMES = frozenset({"config", "ssh_config", "wgetrc", "curlrc", "netrc", "hosts", "makefile", "gnumakefile",
                           "dockerfile", "crontab", "resolv.conf", "nsswitch.conf", "krb5.conf", "proxychains.conf",
                           "proxychains4.conf"})
_RUN_FILE_MAX = 512 * 1024             # the bytes read of a run file: a larger one is refused, but for `_ANY_SIZE`
# The last character of a pane prompt's final word: the command starts after it.
_PROMPT_ENDS = ("$", "#", ">", "%", "❯", "»")


def _name_ext(path: str) -> tuple[str, str]:
    """(the file name of `path` in lower case, its extension, "" for none: a dotfile's name is no extension)."""
    name = posixpath.basename(path).lower()
    return name, name.rsplit(".", 1)[-1] if "." in name.lstrip(".") else ""


def _content_check_mode(path: str, content: str) -> str | None:
    """The mode (`_MODES`) a file is checked in as it is written, by what a program does with it that no line names: a
    nested script, an import, a tool's own configuration. None for a file that contacts nothing by itself."""
    p = posixpath.normpath(path)
    name, ext = _name_ext(p)
    first = content.lstrip("\ufeff").split("\n", 1)[0]
    if first.startswith("#!"):                         # a known language is code; a shell or unknown program: shell
        words = first[2:].split()
        prog = posixpath.basename(words[0]).lower() if words else ""
        if prog in _SHEBANG_LAUNCHERS:                 # #!/usr/bin/env [-S] [VAR=x] bash, #!/bin/busybox sh
            prog = next((posixpath.basename(w).lower() for w in words[1:] if not w.startswith("-") and "=" not in w), "")
        return "code" if language(prog) == "code" else "shell"
    if language(ext) == "shell":
        return "shell"
    if ext in _SCRIPT_EXTS:
        return "code"
    if (name in _CONFIG_NAMES or (not ext and name.endswith("rc")) or p.startswith("/etc/")
            or any(part.startswith(".") for part in p.split("/") if part not in ("", ".", ".."))):
        return "all"
    return None


def _fed_mode(path: str, content: str, tlds: set[str]) -> str | None:
    """"all" for a file a tool reads only where a line feeds it: a configuration by its extension, or a target list (one
    token a line, comments apart, at least one of them a destination). None for any other."""
    if _name_ext(path)[1] in _CONFIG_EXTS:
        return "all"
    lines = [ln.strip() for ln in content.splitlines() if ln.strip() and not ln.lstrip().startswith("#")]
    if lines and all(len(ln.split()) == 1 for ln in lines) and any(any(destinations(ln, tlds)) for ln in lines):
        return "all"
    return None


def _fed_note(ctx, path: str, content: str) -> str:
    """The note of a written file that a tool reads only where a line feeds it (`_fed_mode`), naming its destinations that
    are held, excluded or undeclared; "" where there is none."""
    if _fed_mode(path, content, ctx.scope.tlds) is None:
        return ""
    note = Assessment(ctx.scope, named=destinations(content, ctx.scope.tlds)).note()
    return f"{path} is read as a target list or tool configuration where a line feeds it to a tool: {note}" if note \
        else ""


def passes(ctx, text: CallText, checks: Iterable[Check]) -> str:
    """The `NOTE:`s of `text`, once it and the texts it holds passed `checks`, but for those its use leaves; ToolRefused
    at the first that refuses."""
    notes: list[str] = []
    for check in checks:
        if check in text.use.leaves:
            continue
        if isinstance(check, ModuleType):
            ctx.check(check, text)
        elif note := check(ctx, text):
            notes.append(note)
    return "\n".join(notes)


def _content(ctx, texts: Mapping[str, Iterable[str | None]], env: Env, shell: Shell, use: Use, *, by: Line | None = None, path: str = "",
             build: str = "", within: tuple[Line, int] | None = None, outer: CallText | None = None,
             docs: list[CallText] | None = None) -> str:
    """`passes` of each of `texts`, the content of a file or a here-doc, in each of its modes but None. `env`: the variables a
    script or a program starts with, traced before it; a tool's input has none. `docs`: `CallText.docs` of the text whose
    here-doc it is and which runs it."""
    read = functools.cache(lambda text, traced: walk(text, env if traced else None))
    held = [CallText(_MODES[mode], read(text, mode != "all" and bool(env)), ctx.scope, shell, use, by=by, path=path, build=build,
                     within=within, outer=outer)
            for text, modes in texts.items() for mode in dict.fromkeys(filter(None, modes))]
    if docs is not None:
        docs += held
    return "\n".join(filter(None, [passes(ctx, text, text.kind.checks) for text in held]))


def roe(ctx, _text: CallText) -> None:
    ctx.check_roe()


def display(ctx, text: CallText) -> str:
    return ctx.check_display(text.whole)


def scope(ctx, text: CallText) -> str:
    return ctx.check_scope(text)


def rate(ctx, text: CallText) -> None:
    ctx.check_rate(text)


def deletes(ctx, text: CallText) -> None:
    """The delete guard; an approval the text passed on lets the line's other checks of it pass (`WorkerContext.grant`)."""
    ctx.grant(q.step for q in ctx.check(deleteguard, text).uses)


def at_target(ctx, text: CallText) -> None:
    """The act guard, whose approvals serve the line's other checks as the delete guard's do."""
    ctx.grant(q.step for q in ctx.check(actguard, text).uses)


def quotes(_ctx, text: CallText) -> None:
    """Refuse a text that leaves a quote open."""
    if text.whole.rest()[0].itself.open:
        raise ToolRefused("a quote, a backtick or a $( is opened and never closed, so what follows it cannot be checked "
                          "and bash stops there: close it, or escape it where it is text")


def here_docs(ctx, text: CallText) -> str:
    """Pass each here-doc of `text` that is a text of its own (`Line.rest`): as what the program that reads it runs, as the
    file the text runs or reads, or as a file that is only written. Of a text whose logins another reading counts none is asked."""
    rest, docs = text.whole.rest()
    if not ctx.scope_checked or not docs:
        return ""
    notes: list[str] = []
    _check_substitutions(ctx, text, rest, docs)
    # a body's quotes cannot hide the line's files: they are read off the line without its bodies
    ran = run_files(rest.closed)
    for doc in docs:
        env = rest.of(rest.text[:doc.at]).env(rest.before).end() if doc.expands else {}
        if doc.runs:
            label, texts, use = f"the here-doc {doc.runs} runs", {doc.body: [language(doc.runs) or "code"]}, HELD
        else:
            hows = [how for p in ran if posixpath.basename(p) == posixpath.basename(doc.path) for how in ran[p]]
            label, use = f"{doc.path} (written by this command)", LAID if not hows else MADE if files in text.kind.then else RUN
            texts = _run_texts(doc.path, doc.body, hows, ctx.scope.tlds) or {doc.body: [_content_check_mode(doc.path, doc.body)]}
            env = {**env, **ARGS_LATER}                  # a written script's positionals: checked where it runs
        if not any(map(any, texts.values())):
            if not use.runs and (note := _fed_note(ctx, doc.path, doc.body)):
                notes.append(note)
            continue
        by, within = (rest, None) if use is RUN else (None, (rest, doc.at))
        if loginguard in text.use.leaves:
            use = text.use if not text.use.runs else use._replace(leaves={**use.leaves, **text.use.leaves})
        try:
            note = _content(ctx, texts, env, text.shell, use, by=by, path=doc.path if by is not None else "", within=within, outer=text,
                            docs=text.docs if doc.runs else None)
        except ToolRefused as e:
            raise ToolRefused(f"{label}: {e}") from None
        if note:
            notes.append(f"{label}: {note}")
    return "\n".join(notes)


def _check_substitutions(ctx, text: CallText, rest: Line, docs: tuple[HereDoc, ...]) -> None:
    """Pass the substitutions of each unquoted here-doc where it stands, as bash runs them. `CallText.line` holds them too,
    after the whole text, and both readings must pass."""
    traced = rest.env(rest.before)
    for doc in docs:
        if doc.commands:
            try:
                passes(ctx, CallText(SUBSTITUTION, walk(doc.commands, traced.at(doc.at)), ctx.scope, text.shell, text.use),
                       SUBSTITUTION.checks)
            except ToolRefused as e:
                which = f"{doc.runs} runs" if doc.runs else f"written to {doc.path}"
                raise ToolRefused(f"a substitution in the here-doc {which}, read where the here-doc stands: "
                                  f"{e}") from None


def configurations(ctx, text: CallText) -> None:
    """Refuse a text that writes a resolver or tool configuration, which decides where later connections go, from anything
    but its own literal text. A path the line does not spell out may be one."""
    if not ctx.scope_checked or not (configs := text.configs):
        return
    path = configs[0]
    if readable(path):
        raise ToolRefused(f"{path} is a resolver or tool configuration: write it from literal text on the line "
                          "(echo, printf, a here-doc) so its content is checked")
    masked = unspelled(path)
    if UNSPELLED in masked and UNSPELLED not in posixpath.dirname(masked):
        raise ToolRefused(f"{path} is a file name the line does not spell out, so it may be a resolver or tool "
                          "configuration: write the output to a literal path, or write it from literal text on the "
                          "line (echo, printf, a here-doc) so its content is checked")
    raise ToolRefused(f"{path} lies under a directory the line does not spell out, so it may be a resolver or tool "
                      "configuration: cd to a literal directory first, or write it from literal text on the line "
                      "(echo, printf, a here-doc) so its content is checked")


def check_content(ctx, path: str, content: str) -> str:
    """The `NOTE:`s of what a write leaves in `path`. A target the scope order holds back passes here (`Use.held`): the
    line that runs or reads the file is refused it."""
    if not ctx.scope_checked:
        return ""
    mode = _content_check_mode(path, content)
    if mode is None:
        return _fed_note(ctx, path, content)
    return _content(ctx, {content: [mode]}, ARGS_LATER, on_display(ctx.exec), WRITTEN)


def _run_file_mode(path: str, content: str, how: str, tlds: set[str]) -> str | None:
    """The mode (`_MODES`) a run file's content is checked in, by how the line has it read (`how`: a mode of
    `files.run_files`, or "binary"); None for compiled code and for data that names no targets."""
    if how in ("shell", "code", "all"):
        return how
    if how == "binary":
        return None
    if how == "exec" and not content.startswith("#!"):
        return "shell"                                   # the kernel refuses it, so the shell that ran the line runs it
    return _content_check_mode(path, content) or _fed_mode(path, content, tlds)


def _run_texts(path: str, content: str, hows: Iterable[str], tlds: set[str]) -> dict[str, list[str | None]]:
    """What is checked of a run file, each text with its modes (`_run_file_mode`): its content, for a way it is read (`hows`)
    that names the keys of a described file without the block that describes it (`yamlio.undescribed`)."""
    texts: dict[str, list[str | None]] = {}
    for how, *keys in (h.split(":") for h in hows):
        texts.setdefault(undescribed(content, keys) if keys else content, []).append(_run_file_mode(path, content, how, tlds))
    return texts


# The modes in which no size refuses a file: a path-shaped argument ("auto": a wordlist, a compiler's source), checked by
# its first `_RUN_FILE_MAX` bytes, and compiled code ("binary"), never checked as text.
_ANY_SIZE = frozenset({"auto", "binary"})


def _binary(raw: str) -> bool:
    """Whether bash refuses to run an executed file as a script (`check_binary_file`: the ELF magic, or a NUL in the first
    line of its first 80 bytes), so the kernel runs it or nothing does. `raw`: its content, NULs kept."""
    head = raw.encode("utf-8", "replace")[:80]           # a decoded byte re-encodes to as many bytes or more
    return not raw.startswith("#!") and (head.startswith(b"\x7fELF") or b"\0" in head.split(b"\n", 1)[0])


_SHEBANG_MAX = 255                                       # the bytes of a `#!` line the kernel reads (BINPRM_BUF_SIZE - 1)


def _script_text(path: str, raw: str) -> str:
    """The text checked of run file `path`: `raw` without its NULs, which bash and dash drop. A `#!` line the kernel cuts (at
    a NUL, or at `_SHEBANG_MAX` bytes) stands first as the kernel reads it, then as the interpreter does."""
    text = raw.replace("\0", "")
    if not raw.startswith("#!"):
        return text
    line = re.split(r"[\n\0]", raw, maxsplit=1)[0]
    if "\ufffd" in line and len(line.encode()) > _SHEBANG_MAX:
        raise ToolRefused(f"{path}: its #! line holds bytes that are no UTF-8 and may be longer than the "
                          f"{_SHEBANG_MAX} bytes the kernel reads of it, so what the kernel runs cannot be told: keep "
                          f"the #! line under {_SHEBANG_MAX} bytes")
    cut = line.encode()[:_SHEBANG_MAX].decode("utf-8", "ignore")
    first = text.split("\n", 1)[0]
    return text if cut == first else f"{cut} {first[2:]}{text[len(first):]}"


def _each_path(cwd: str) -> str:
    """The head of a pod script that takes each of its arguments as path `$f`, from the directory the shell expression
    `cwd` names, or the workspace. The caller closes the loop."""
    return (f'cd {cwd} 2>/dev/null || cd {pocguard.WORKSPACE}; for f in "$@"; do case $f in "~") f=$HOME;; "~/"*) '
            f'f="$HOME/${{f#"~/"}}";; esac; ')


# A run file that may be the image's (`$e`) is read through one descriptor, fd 3, so a path swapped meanwhile cannot pair
# one file's facts with another's bytes. `_CHANGED` sets `$t`, the change time of that file: only where it is the file `$r`
# names (`-ef`: a `$( )` cuts a name's last newlines) and its mount's point is `/`, else empty. The time is taken again
# after the content, as a write between the two moves it.
_OPEN = 'exec 3<&-; { command exec 3< "$f"; } 2>/dev/null; '
_TIME = "find -L /proc/self/fd/3 -maxdepth 0 -printf %C@ 2>/dev/null"
_CHANGED = ('t=; if [ "$f" -ef "$r" ] && [ -e /proc/self/fdinfo/3 ]; then i=; '
            'while read -r k v; do [ "$k" = mnt_id: ] && i=$v; done < /proc/self/fdinfo/3; m=; '
            '[ -n "$i" ] && while read -r a _ _ _ p _; do [ "$a" = "$i" ] && m=$p; done < /proc/self/mountinfo; '
            f'[ "$m" = / ] && t=$({_TIME}) || t=; fi; ')
_CHANGED_AT = re.compile(r"(\d{1,12})\.(\d{9})0?")     # find prints a tenth digit of the fraction, a zero


def _read(n: int) -> str:
    """The pod side of reading a run file's first `n` bytes; of one named `-`, stdin's."""
    return f'if [ -n "$e" ]; then head -c {n} <&3; else head -c {n} -- "$f"; fi; '


class RunFile(NamedTuple):
    """What the pod holds at the path of a run file."""
    kind: Literal["file", "other", "nothing"]   # a readable file; a directory, a pipe or a file that cannot be read; nothing
    place: str                          # where it resolves, symlinks followed (`pocguard.RESOLVED_PLACE`)
    text: str = ""                      # a readable file's content (its first `_RUN_FILE_MAX` bytes) as `_script_text` reads it
    large: bool = False                 # it is larger than `_RUN_FILE_MAX` bytes
    binary: bool = False                # it is a binary if executed (`_binary`)
    changed: int | None = None          # its change time in nanoseconds, where `_CHANGED` tells it and the read saw no write


def _read_run_files(ex, paths: list[str], cwd: str, alone: Collection[str] = frozenset()) -> dict[str, RunFile]:
    """What the pod holds at each of `paths`, read in one pod exec from the directory the shell expression `cwd` names. The
    change time is told of the paths of `alone` alone, but for `-` and what lies under `/proc/`."""
    token = secrets.token_hex(8)                             # per call: file content cannot spoof the markers
    sentinel, again = f"__MAGI_RUN_FILE_{token}__", f"__MAGI_RUN_AGAIN_{token}__"
    held = " ".join(str(k) for k, p in enumerate(paths, 1) if p in alone)
    script = (f'{UNDER}n=0; {_each_path(cwd)}n=$((n+1)); {pocguard.RESOLVED_PLACE}; e=; case " {held} " in *" $n "*) '
              'case $f in -|/proc/*) ;; *) case $r in /proc/*) ;; *) e=1;; esac;; esac;; esac; '
              f'if [ -f "$f" ] && [ -r "$f" ]; then t=; if [ -n "$e" ]; then {_OPEN}{_CHANGED}fi; '
              f'if [ -n "$(find "$r" -size +{_RUN_FILE_MAX}c 2>/dev/null)" ]; '
              f'then printf "%s!%s %s\\n" {sentinel} "$q" "$t"; {_read(_RUN_FILE_MAX)}else printf "%s+%s %s\\n" '
              f'{sentinel} "$q" "$t"; {_read(_RUN_FILE_MAX + 1)}fi; s=$?; '
              f'[ -z "$t" ] || printf %s%s {again} "$({_TIME})"; [ -z "$e" ] || exec 3<&-; (exit $s); '
              f'elif [ -e "$f" ]; then printf "%s/%s\\n" {sentinel} "$q"; '
              f'else printf "%s-%s\\n" {sentinel} "$q"; fi; done')
    try:
        code, out, err = ex.sh(script, args=paths)
    except ExecError as e:
        code, out, err = -1, "", str(e)
    parts = out.split(sentinel)[1:]
    if code != 0 or len(parts) != len(paths):
        raise ToolRefused(f"not run: the files it runs ({', '.join(paths)}) could not be read to check them "
                          f"({(err or out).strip()[-200:] or f'exit {code}'}) — retry") from None
    files: dict[str, RunFile] = {}
    for p, part in zip(paths, parts, strict=True):
        head, _, body = part.partition("\n")
        place, _, at = head[1:].partition(" ")
        if head[:1] not in ("+", "!"):
            files[p] = RunFile("other" if head[:1] == "/" else "nothing", place)
            continue
        body, same = _footed(body, at, again)
        m = _CHANGED_AT.fullmatch(at) if same else None
        files[p] = RunFile("file", place, _script_text(p, body[:_RUN_FILE_MAX]), binary=_binary(body),
                           large=head[:1] == "!" or len(body) > _RUN_FILE_MAX,
                           changed=int(m.group(1)) * 10**9 + int(m.group(2)) if m else None)
    return files


def _footed(body: str, at: str, again: str) -> tuple[str, bool]:
    """(the content of a read whose header gave change time `at`, whether the one after the content equals it). A process of
    the pod can read the marker `again`, so a content that holds it too never counts as unchanged."""
    if not at:
        return body, False
    before, sep, after = body.rpartition(again)
    if not sep or not _CHANGED_AT.fullmatch(after):
        return body, False
    return before, after == at and again not in before


def _alone(files: Ways, paths: list[str] | None, moved: bool = False) -> set[str]:
    """The run files of `files` that may be the image's own: the line only runs them and is not seen writing them or into
    their directory, by name. `paths`: what it writes, with the lines typed before it; None when that is unknown."""
    if paths is None:
        return set()
    written = {_last_name(w) for w in paths}
    if moved and written & {".", ".."}:                  # a directory the line's `cd` decides: it may be any file's
        return set()

    def writes(path: str) -> bool:
        return bool({_last_name(path), _last_name(posixpath.dirname(path))} & written)

    modes: dict[str, set[str]] = {}
    for path, hows in files.items():
        modes.setdefault(_spelling(path), set()).update(hows)
    # a program the line writes and runs by its path may be the interpreter of its scripts
    runs = {"exec"} if any("exec" in hows and writes(path) for path, hows in files.items()) else _RUNS
    return {p for p in files if modes[_spelling(p)] <= runs and not writes(p)}


def _spelling(path: str) -> str:
    """`path` without its `.` parts and repeated slashes. A `..` stays: the directory before it may be a link elsewhere."""
    rest = "/".join(part for part in path.split("/") if part not in ("", "."))
    return f"/{rest}" if path.startswith("/") else rest or "."


def _last_name(path: str) -> str:
    """The last name of `path` once normalised (`img/.` and `img/` are `img`), `/` for the root in any spelling (`//`)."""
    name = posixpath.normpath(path)
    return "/" if name.startswith("/") and not name.strip("/") else posixpath.basename(name)


def _image_files(ex, alone: set[str], held: Mapping[str, RunFile]) -> set[tuple[str, str]]:
    """The files of `alone` that are the pod image's own: on the container's root filesystem, last changed before its
    creation, which any write moves past it. Pod programs tell the facts: a worker that replaces one decides them (ADR-0026)."""
    run = {p: at for p in alone if (at := held[p].changed) is not None}
    born = ex.created_ns() if run else None
    return set() if born is None else {(p, "exec") for p, at in run.items() if at < born}


# The pod side of `_Chdirs`: for each directory `$f`, "+" when a `cd` into it succeeds, "-" when no directory is there, "?"
# when it, or the nearest directory above it, is one the check may not enter. CDPATH is never searched.
_ENTERS = ('if (CDPATH= cd -- "$f") 2>/dev/null; then a=+; elif [ -d "$f" ]; then a="?"; else p=$f; '
           'while [ ! -e "$p" ] && [ ! -L "$p" ]; do case $p in */*) p=${p%/*}; p=${p:-/};; *) p=.;; esac; done; '
           'if [ -d "$p" ] && ! (CDPATH= cd -- "$p") 2>/dev/null; then a="?"; else a=-; fi; fi; ')


class _Chdirs:
    """Where a line's changes of directory take the shell (`extract.Enters`), as the pod answers for each directory, named
    from where the line starts (`cwd`, a shell expression). One it has not answered for is taken to be entered."""

    def __init__(self, ex, cwd: str) -> None:
        self.ex, self.cwd = ex, cwd
        self.answers: dict[str, str] = {}
        self.met: dict[str, None] = {}                  # the directories this reading's changes needed, in order
        self.named: list[str] = []                      # the files the last walk named
        self.changes = 0                                # how many changes of directory the line's readers met
        # The readings of the line whose files are all checked, and the ones of them that refuse a missing file.
        self.readings: tuple[Enters, ...] = (self,)
        self.sure: tuple[Enters, ...] = (self,)

    def __call__(self, place: int, dirs: list[str]) -> bool:
        self.changes = max(self.changes, place + 1)
        self.met.update(dict.fromkeys(dirs))
        return all(self.answers.get(d) != "-" for d in dirs)

    def settle[T](self, walk: Callable[[], tuple[T, list[str]]]) -> T:
        """The value of `walk`, which returns it with the files the line names, once the pod has answered for each directory.
        The line is read with its changes made or not in every combination: it may skip one, and one may fail."""
        self.readings = self.sure = (self,)
        value, self.named = walk()
        if not self.named or not self.changes:
            return value
        every = combinations(self.changes)
        if every is None:
            raise ToolRefused(f"not run: the line changes directory {self.changes} times, more than the {CHANGES_READ} "
                              "whose every combination (each change made, failed or skipped) the check reads to tell "
                              f"where it runs {', '.join(self.named[:5])}: split it")
        # every change made counts as sure beside the pod's answers: the line may make a directory before its `cd` into it
        self.readings, self.sure = (self, *every), (self, every[-1])
        value, self.named = walk()
        met = [*self.met, *(d for made in every for d in made.met)]
        asked = list(dict.fromkeys(d for d in met if d not in self.answers))
        if asked:
            self._read(asked)
        self._decided(met)
        if not asked:
            return value
        self.met = {}
        value, self.named = walk()
        return value

    def _read(self, dirs: list[str]) -> None:
        sentinel = f"__MAGI_CHDIR_{secrets.token_hex(8)}__"
        try:
            code, out, err = self.ex.sh(f'{_each_path(self.cwd)}{_ENTERS}printf "%s%s\\n" {sentinel} "$a"; done',
                                        args=dirs)
        except ExecError as e:
            code, out, err = -1, "", str(e)
        parts = [p.strip() for p in out.split(sentinel)[1:]]
        if code != 0 or len(parts) != len(dirs) or not set(parts) <= {"+", "-", "?"}:
            raise ToolRefused(f"not run: the directories its cd changes into ({', '.join(dirs)}) could not be read to "
                              f"tell where it runs {', '.join(self.named[:5])} "
                              f"({(err or out).strip()[-200:] or f'exit {code}'}) — retry") from None
        self.answers.update(zip(dirs, parts, strict=True))

    def _decided(self, met: list[str]) -> None:
        """Refuse the line where the pod cannot tell whether the shell enters one of `met`, the directories it changes into."""
        stuck = next((d for d in met if self.answers.get(d) == "?"), None)
        if stuck is not None:
            raise ToolRefused(f"not run: the pod cannot tell whether this line's cd into {stuck} succeeds (a directory "
                              f"there the check may not enter), so where it runs {', '.join(self.named[:5])} is "
                              "unknown and cannot be checked: name the files without that cd")


# The modes of a run file the line runs (`files.run_files`): executed by its path, or the program of a shell or an
# interpreter, sourced included.
_RUNS = frozenset({"shell", "code", "exec"})


class _Typed(NamedTuple):
    """The text of a line, given to exec, typed or read off a pane."""
    whole: Line                                         # as written; of one read off a pane, its commands
    commands: list[Line]                                # the line; of one read off a pane, each command it may hold
    before: Line | None = None                          # the lines typed before it in the same send, each with its newline
    known: bool = True                                  # those are all that were typed since the pane's directory was read
    pane: bool = False                                  # it is read off a pane

    def sent(self, text: str) -> Line:
        """`text` of the line after the lines typed before it."""
        return self.whole.of(self.before.text + text if self.before is not None and self.known else text)


class _Lines(NamedTuple):
    """A line's commands as `_readings` reads them under every reading of its directory changes."""
    typed: _Typed
    commands: list[tuple[Ways, Line]]                   # each command's run files, the readings' merged, and its text
    envs: dict[str, Env]                                # the positionals of the scripts they run
    maybe: frozenset[str]                               # the run files only the readings not `_Chdirs.sure` name
    moved: bool                                         # the line, or one before it, changes directory
    readings: tuple[Enters, ...]                        # each way the line's own changes of directory may go
    configs: Callable[[], list[str]] = list             # the resolver and tool configurations it writes on the pod (`_reading`)

    @property
    def text(self) -> str:
        """The text the files of its commands are read from."""
        return "\n".join(line.text for _, line in self.commands)


# Why a run file is refused, by its outcome (`_outcome`).
_REFUSED = {
    "no file": "{} is a directory where this line runs it, or another thing than a readable file: name the file to run or read",
    "written": "{} is written and run by the same command line, so it cannot be checked before it runs: write it first "
               "(write_file, or its own exec), then run it",
    "missing": "{} is no readable file where this line runs it, so it cannot be checked before it runs: name the script "
               "where it lies (a cd on the line counts), or make it first in its own exec",
}


def _outcome(away: bool | None, held: Literal["file", "other", "nothing"],
             does: Literal["spells", "writes", "runs", "feeds"]) -> tuple[str, ...]:
    """What comes of a run file: the texts to check (the "body" the line writes, what the "pod" holds), a key of `_REFUSED`,
    "unread" (it passes with a note) or nothing. `away`: the pod may rightly lack it (None: nothing says)."""
    match away, held, does:
        case True, "file", _: return ("pod",)
        case True, _, _: return ()
        case _, "other", "feeds": return ()
        case _, "other", _: return ("no file",)
        case _, _, "writes": return ("written",)
        case _, "file", "spells": return ("body", "pod")
        case _, _, "spells": return ("body",)
        case _, "file", _: return ("pod",)
        case None, _, _: return ("unread",)
        case _, _, "runs": return ("missing",)
        case _: return ()


def poc(ctx, text: CallText) -> None:
    """Refuse what the text's commands run and copy out of the PoC quarantine (`pocguard.check_line`)."""
    if isinstance(text, _Sent):
        start, read = text.shell.start, text.read
        pocguard.check_line(ctx, text.shell, read.commands, readings=read.readings,
                            at=(start or None) if isinstance(start, str) else None)
    else:
        pocguard.check_line(ctx, text.shell, [_line_files(text.whole)])


def files(ctx, text: CallText) -> str:
    """Pass each pod file the line has a program act on, in every way it is read, as `_outcome` says. Of one of the
    pod image only the place is checked (`pocguard.check_resolved`); an "unreadable" one (`bash $F`) passes here."""
    if not ctx.scope_checked:
        return ""
    read = cast(_Sent, text).read
    typed, shell = read.typed, text.shell
    ex, starts = shell.ex, shell._replace(start=text.start)
    named: Ways = {}
    for found, _ in read.commands if ex is not ctx.aside else ():
        join_ways(named, {p: hows for p, hows in found.items() if "unreadable" not in hows})
    if not named:
        return ""
    line, by = typed.sent(read.text), typed.whole.of(read.text)
    paths = written_paths(line)
    copied = {posixpath.basename(p) for p in copied_sources(line) or ()}
    into = {_last_name(p) for p in paths or ()}
    bodies = functools.cache(lambda: _heredoc_files(typed.sent(typed.whole.text), read.moved or typed.before is not None)
                             if typed.known and not typed.pane else {})
    alone = _alone(named, paths if typed.known else None, read.moved)
    held, remote = _read_run_files(ex, list(named), shell.cwd, alone), shell.elsewhere()
    image = {p for p, _ in _image_files(ex, alone, held)}
    run = [p for p in held if p not in image]
    if too_large := next((p for p in run if held[p].large and any(         # a binary the line executes is the kernel's to run
            how.partition(":")[0] not in _ANY_SIZE and not (how == "exec" and held[p].binary) for how in named[p])), None):
        raise ToolRefused(f"{too_large} is larger than {_RUN_FILE_MAX >> 10} KiB: a run file is checked whole — split it")
    pocguard.check_resolved(ctx, named, {p: file.place for p, file in held.items()})

    def does(path: str) -> Literal["spells", "writes", "runs", "feeds"]:
        name = posixpath.basename(path)
        over = name in copied and not into.isdisjoint(
            {_last_name(posixpath.dirname(path)), *((".", "..") if read.moved else ())})
        # in a line read off a pane, the file a `>` writes reads as one it runs (`_pane_commands`)
        if not (typed.pane and held[path].kind == "file") and (paths is None or name in into or over):
            return "spells" if not over and posixpath.normpath(path) in bodies() else "writes"
        return "runs" if any(named[path].get(m) for m in _RUNS) else "feeds"

    outcomes = [(path, what) for path in run
                for what in _outcome(path in read.maybe or remote, held[path].kind, does(path))]
    notes = [f"NOTE: `{path}` was not read: name it by its absolute path, or run it with `session_send`."
             for path, what in outcomes if what == "unread"]
    for path, what in outcomes:
        if what == "unread":
            continue
        if what in _REFUSED:
            raise ToolRefused(_REFUSED[what].format(path))
        new = what == "body"
        body = bodies()[posixpath.normpath(path)] if new else held[path].text
        elf = held[path].binary and not new
        cut = held[path].large and not new               # what follows may repeat a key or use an anchor
        hows = ["binary" if how == "exec" and elf else how.partition(":")[0] if cut else how for how in named[path]]
        try:
            note = _content(ctx, _run_texts(path, body, hows, ctx.scope.tlds), read.envs.get(path, {}), starts,
                            RUN if new or (path, "body") not in outcomes else OLD, by=by, path=path,
                            build=pocguard.build_run(named[path], held[path].place) or "", outer=text)
        except ToolRefused as e:
            raise ToolRefused(f"{path} (run or read by this command): {e}") from None
        if note and not new:                             # a here-doc's body: `here_docs` noted it
            notes.append(f"{path}: {note}")
    return "\n".join(notes)


def _heredoc_files(line: Line, moved: bool) -> dict[str, str]:
    """{path: body} of the files `line` writes whole from a quoted here-doc (`cat > f <<'EOF'`), each the only write of its
    name. `moved`: the line changes directory, so a relative path is left out."""
    every = each_write(line)
    if every is None:
        return {}
    names = [posixpath.basename(p) for p in every]
    out: dict[str, str] = {}
    for doc in line.heredocs():
        if (doc.expands or not doc.path or doc.kept != f"cat > {doc.path}"
                or names.count(posixpath.basename(doc.path)) != 1 or moved and not doc.path.startswith("/")):
            continue
        out[posixpath.normpath(doc.path)] = doc.body
    return out


def _line_files(line: Line, enters: Enters | None = None, at: str = "") -> tuple[Ways, Line]:
    """(`files.run_files` of `line`, the text they were read from): without its here-docs' bodies, but with the files that a
    here-doc's shell script or an unquoted body's substitutions run. `at`, `enters`: as `run_files` takes them."""
    whole, docs = line.rest()
    files, text = run_files(whole, at=at, enters=enters), whole.closed.text
    for doc in docs:
        for sub in ([doc.body] if language(doc.runs) == "shell" else []) + ([doc.commands] if doc.commands else []):
            more, body = _line_files(line.of(sub), enters, at)
            join_ways(files, more)
            text += "\n" + body.text
    return files, line.of(text)


def _later(enters: Enters, changes: int) -> Enters:
    """`enters` for a line whose changes of directory come after the `changes` of the lines typed before it."""
    return enters if not changes else lambda place, dirs: enters(place + changes, dirs)


def _settled(shell: Shell, typed: _Typed) -> _Lines:
    """The line `typed` in `shell`, once the pod answered where its changes of directory go (`_Chdirs.settle`)."""
    dirs = _Chdirs(shell.ex, shell.cwd)
    return dirs.settle(lambda: _readings(dirs, typed))


def _readings(dirs: _Chdirs, typed: _Typed) -> tuple[_Lines, list[str]]:
    """(the line read under each of `_Chdirs.readings`, every file a reading names, copied sources included): what
    `_Chdirs.settle` walks. A reading covers the changes of the lines typed before it as well."""
    before = typed.before
    merged: list[tuple[Ways, Line]] = []
    envs: dict[str, Env] = {}
    named: list[str] = []
    sure: set[str] = set()
    maybe: set[str] = set()
    owns = tuple(_later(e, 0 if before is None else before.changes) for e in dirs.readings)
    for enters, own in zip(dirs.readings, owns, strict=True):
        at = "" if before is None else before.leaves(enters)
        for k, (found, line) in enumerate(_line_files(command, own, at) for command in typed.commands):
            if k == len(merged):
                merged.append(({}, line))
            join_ways(merged[k][0], found)
            (sure if enters in dirs.sure else maybe).update(found)
            for path, e in script_envs(line, line.before, own, at).items():
                envs.setdefault(path, e)
            named += [*found, *(copied_sources(line, at=at, enters=own) or [])]
    return _Lines(typed, merged, envs, frozenset(maybe - sure), bool(dirs.changes), owns), list(dict.fromkeys(named))


def _reading(typed: _Typed, shell: Shell, checked: bool) -> _Lines:
    """The line `typed` of `shell` with the configurations it writes on the pod (`checked`: there is a scope). Whether the
    shell is on another machine may take a pod call, so only a line that acts on a file asks it."""
    def acts(commands: Iterable[tuple[Collection[str], Line]], readings: tuple[Enters | None, ...] = (None,)) -> bool:
        return any(files or any(pocguard.quarantine_copies(ran, None, e) for e in readings) for files, ran in commands)

    def configs(start: str | Callable[[], str]) -> list[str]:
        return [p for _, ran in read.commands for p in config_writes(ran, ran.before, start, typed.before)]

    if typed.pane:
        away = acts((files or config_writes(ran), ran) for files, ran in map(_line_files, typed.commands)) and shell.elsewhere()
        read = _settled(shell, typed)
        return read._replace(configs=lambda: [] if away else configs(shell.start))
    read = _settled(shell, typed)
    writes = configs(shell.start if checked else "") if shell.typed else []
    here = not (writes or acts(read.commands, read.readings)) or shell.elsewhere() is False
    return read._replace(configs=lambda: writes if here else [])


@dataclass(frozen=True, eq=False)
class _Sent(CallText):
    """A line in the shell it is given to."""
    typed: _Typed = field(kw_only=True)

    @cached_property
    def read(self) -> _Lines:
        return _reading(self.typed, self.shell, self.scope is not None)

    @property
    def start(self) -> str | Callable[[], str]:
        return self.shell.start if self.typed.before is None else ""       # a line typed before it may have moved it

    @property
    def configs(self) -> list[str]:
        return self.read.configs() if self.shell.typed else super().configs


def check_exec_line(ctx, ex, line: Line, cwd: str) -> str:
    """The `NOTE:`s of a line exec or job_start runs in the directory `cwd` (a path), once it passed. The call then goes on
    (`WorkerContext.goes_on`)."""
    at = posixpath.normpath(posixpath.join(pocguard.WORKSPACE, cwd))
    shell = Shell(ex, shlex.quote(cwd), at, lambda: False, typed=False)
    notes = passes(ctx, _Sent(EXEC, line, ctx.scope, shell, at=at, typed=_Typed(line, [line])), (*EXEC.checks, *EXEC.then))
    ctx.goes_on()
    return notes


def check_in_terminal(ctx, kind: Kind, line: Line, shell: Shell, *, earlier: str = "", pane_start: bool = True) -> str:
    """The `NOTE:`s of a typed line of `kind` in its terminal, once it passed `Kind.then`. `earlier`, `pane_start`:
    `_Typed.before` (each line ended by its newline) and `_Typed.known`."""
    typed = _Typed(line, [line], walk(earlier) if earlier else None, pane_start)
    before = CallText(kind, typed.before, ctx.scope, shell) if typed.before is not None else None
    return passes(ctx, _Sent(kind, line, ctx.scope, shell if pane_start else shell._replace(start=""), typed=typed, outer=before), kind.then)


def _session_cwd(name: str) -> str:
    """The shell expression for session `name`'s working directory (its pane's current path)."""
    return f"\"$({ExecService.pane_path_script(name)})\""


def _pane_start(ex, name: str) -> Callable[[], str]:
    """The directory of session `name`'s pane, asked of the pod once, when a line first needs it; "" (unknown: a relative
    path that climbs above it may lie anywhere) when the pane cannot be read."""
    @functools.cache
    def start() -> str:
        try:
            return ex.session_path(name)
        except ExecError:
            return ""
    return start


def session_shell(ex, name: str, client: str, handed: Handed = (None, None), *, first: bool = True) -> Shell:
    """Session `name` as the shell of a line. It is on another machine while `client`, with which an earlier line opened a
    shell there, is in front. It is the pod's own while that waits at its prompt, for the `first` line of a call alone, which may hand
    the terminal over. The pod is asked each of the two once."""
    return Shell(ex, _session_cwd(name), _pane_start(ex, name),
                 functools.cache(lambda: bool(client) and _remote_pane(ex, name, client)), name, handed=handed,
                 own=functools.cache(lambda: first and _at_prompt(ex, name)))


def _pane_commands(line: str) -> list[str]:
    """The commands a line read off a pane may hold: what follows each word that ends like a prompt, the longest first, or
    the whole line when no word does."""
    words = line.split()
    starts = [k + 1 for k, w in enumerate(words) if w.endswith(_PROMPT_ENDS)] or [0]
    return [" ".join(words[k:]) for k in starts]


_BANG_LITERAL = frozenset(" \t\n=(;")     # a `!` before one of these, or at the end, is literal to zsh and bash


def history_designator(command: str) -> str | None:
    """The history expansion `command` (a pane line's text after its prompt) would undergo at Enter, or None. A backslash
    spares nothing: zsh's line editor shows a typed `!` as `\\!` in the pane, the same as a typed `\\!`."""
    if command.lstrip().startswith("^"):
        return "^"
    single = double = escaped = False
    for i, c in enumerate(command):
        if escaped:
            escaped = False
            if c != "!":
                continue
        if c == "\\" and not single:
            escaped = True
        elif c == "'" and not double:
            single = not single
        elif c == '"' and not single:
            double = not double
        elif c == "#" and not single and not double and (i == 0 or command[i - 1].isspace()):
            return None
        elif c == "!" and not single and not (i and command[i - 1] == "$"):      # `$!` is the last job's pid
            nxt = command[i + 1] if i + 1 < len(command) else ""
            if nxt and nxt not in _BANG_LITERAL:
                return command[i:].split()[0][:12]
    return None

def check_pane_line(ctx, shell: Shell, env: Env) -> tuple[str, CallText]:
    """(the `NOTE:`s, the command) of the line session `shell` shows at the cursor, once it passed as its Enter would run it;
    refused where the pane may not show it whole. `env`: the variables traced before it."""
    try:
        line = shell.ex.session_line(shell.name)
    except PartialLine as e:
        raise ToolRefused(f"not sent: the pane may show only part of the session line ({e}); the line is still "
                          "typed — clear it (Ctrl-U), then send lines shorter than the pane width (Ctrl-L clears a "
                          "full-width row of output above the line), or run the command with exec or "
                          "job_start") from None
    except ExecError as e:
        raise ToolRefused("not sent: the session line holds keys the harness cannot follow (cursor keys, tab completion, a "
                          f"non-ASCII character) or its pane is not one it opened, and the pane could not be read ({e}); "
                          "the line is still typed — retry, or clear it (Ctrl-U) and type it in full") from None
    try:
        for c in _pane_commands(line):
            if (d := history_designator(c)) is not None:
                raise ToolRefused(f"the line holds a history expansion ({d}) the shell would run as text the check "
                                  "never sees: write the command out, or quote the word in single quotes")
        walked = walk(line, env)
        commands = [walked.of(c) for c in _pane_commands(line)]
        row = CallText(PANE_ROW, walk(line) if walked.before else walked, ctx.scope, shell)      # no shell reads its row
        command = CallText(PANE, commands[0], ctx.scope, shell)
        passes(ctx, row, PANE_ROW.checks)
        shown = passes(ctx, command, PANE.checks)
        whole = walked.of("\n".join(_pane_commands(line)))
        note = passes(ctx, _Sent(PANE, whole, ctx.scope, shell, typed=_Typed(whole, commands, pane=True)), PANE.then)
        return "\n".join(n for n in (shown, note) if n), command
    except ToolRefused as e:
        raise ToolRefused(f"not sent: the session line reads {line!r}; {e} — the line is still typed: clear it (Ctrl-U) "
                          "or edit it; change a file with edit_file or write_file, not in an editor") from None


def _remote_pane(ex, name: str, client: str) -> bool:
    """Whether `client`, or the interpreter of a script its row names (`psexec.py`), is in front in session `name`'s pane, so
    that typed lines reach another machine. False when the pane cannot be read: the pod's files are then checked."""
    try:
        command = posixpath.basename(ex.session_command(name)).lower()
    except ExecError:
        return False
    ran, of = row(command), row(client)
    return command == client[:15] or ran is not None and of is not None and any(    # a process name: 15 characters
        ran is row(SCRIPT_RUNNERS.get(_name_ext(n)[1], "")) for n in of.names)


def _at_prompt(ex, name: str) -> bool:
    """Whether the pod's own shell waits at its prompt in session `name`'s pane. False when the pane cannot be read."""
    try:
        return language(ex.session_shell(name)) == "shell"
    except ExecError:
        return False


# ---------------------------------------------------------------------------- which checks each kind of text passes
# The checks of what a text contacts, which credentials it uses and what it tries, in the order they are asked.
_ASKED: tuple[Check, ...] = (reconguard, credguard, loginguard, scope, bruteguard, noiseguard)
_NAMED = _ASKED[1:]                                      # those of a text no program runs
_AGAIN = tuple(c for c in _ASKED if c is not loginguard)      # those of a text read twice: a login of it is counted once
_ROE = {roe: "asked once for the call, before its lines are read"}
_BY_ITS_LINE = {roe: "asked for the line that runs or reads it", rate: "a token is a line's: what a file or a here-doc contacts draws none",
                place.check_typed: "neither a path nor a package install that a file holds is looked for",
                files: "the files a file names are not read"}
_TYPED_ON = {quotes: "the shell reads on: the files are read up to the word that opens the quote, the destinations to the end",
             here_docs: "a line holds no newline: the body is the lines typed after it"}
_NO_SHELL = {display: "no shell runs it", configurations: "no shell runs it", quotes: "no shell reads it",
             here_docs: "no shell reads it", poc: "no shell runs it", killguard.check: "no shell runs it"}

EXEC = Kind(Reader.EXEC, "shell", (roe, display, *_ASKED, rate, configurations, quotes, here_docs),
            (poc, files, deletes, at_target, killguard.check),
            {place.check_typed: "it says where the line runs, before its checks (`place.of_line`)"}, apart=True)
TYPED = Kind(Reader.TYPED, "shell", (*_ASKED, rate, display),
             (place.check_typed, poc, configurations, files, deletes, at_target, killguard.check), {**_ROE, **_TYPED_ON})
DISPLAY = Kind(Reader.CONTENT, "shell", (*_NAMED, rate), TYPED.then,
               {**_ROE, **_TYPED_ON, reconguard: "it may be typed into a program's field, where nothing runs it",
                display: "what a terminal there types on the display is not followed"}, told=False)
FIELD = Kind(Reader.CONTENT, "shell", _AGAIN[1:], (),
             {**_ROE, **DISPLAY.leaves, rate: "nothing is sent yet",
              **dict.fromkeys((loginguard, *DISPLAY.then), "the line passes it at its Return")}, told=False)
PANE_ROW = Kind(Reader.CONTENT, "shell", (*_AGAIN[1:], rate), (),
                {**_ROE, **_TYPED_ON, **dict.fromkeys((reconguard, loginguard, display, *TYPED.then), "the command the row holds passes it")},
                told=False)
PANE = Kind(Reader.TYPED, "shell", (*_ASKED, display), (poc, configurations, files, deletes, at_target, killguard.check),
            {**_ROE, **_TYPED_ON, rate: "its row draws the token",
             place.check_typed: "asked after the others, as the line is about to be entered (`panes.session_send`)"}, told=False)
SCRIPT = Kind(Reader.SCRIPT, "shell",
              (poc, display, *_ASKED, configurations, quotes, here_docs, deletes, at_target, killguard.check), (), _BY_ITS_LINE, apart=True)
PROGRAM = Kind(Reader.PROGRAM, "code", (reconguard, credguard, loginguard, scope, noiseguard, deletes, at_target), (),
               {**_BY_ITS_LINE, **_NO_SHELL, bruteguard: "a command in a program's source is not read"})
LIST = Kind(Reader.CONTENT, "all", (*_NAMED, deletes, at_target), (),
            {**_BY_ITS_LINE, **_NO_SHELL, reconguard: "nothing runs it: the line that feeds it to a tool is asked"})
SUBSTITUTION = Kind(Reader.SCRIPT, "shell", _AGAIN, (),
                    {roe: _BY_ITS_LINE[roe],
                     quotes: "bash runs nothing past the quote one leaves open, and goes on",
                     **dict.fromkeys((loginguard, display, configurations, poc, deletes, at_target, killguard.check),
                                     "the text whose here-doc holds it passes it, read with what its here-docs substitute"),
                     here_docs: "a here-doc it holds is read as its own text",
                     rate: "the line draws the token, a script none", files: "a line's files are read, a script's are not",
                     place.check_typed: "an exec line's place is told with what its here-docs substitute, a script's is not"})
_MODES = {"shell": SCRIPT, "code": PROGRAM, "all": LIST}

_ACTS = (poc, deletes, at_target, killguard.check)
HELD = Use(dict.fromkeys(_ACTS, "read with the line whose here-doc it is"))
MADE = Use({**HELD.leaves, loginguard: "the line runs it as a file, which passes it"})
OLD = Use({loginguard: "the line writes the file anew before it runs it, and what it writes passes it"})
LAID = Use(dict.fromkeys((credguard, loginguard, display, quotes, *_ACTS), "nothing runs it yet: the line that does passes it"),
           runs=False)
WRITTEN = LAID._replace(held=False)
