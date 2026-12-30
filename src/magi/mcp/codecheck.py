"""What a finding says about the audited code, held to the repository in the pod before the finding is recorded or
accepted (docs/architecture/worker-tools.md, "A finding's fix site and cited code"), and the one reader of an audited
repository.

- A definition is read from the text with no parser (`_defines`), so one quoted in a comment counts.
- A cited name with no `/` that the repository's top directory lacks is no citation: a host and its port read the same.
- What holds in one of the repository's checkouts holds.
- `checkouts` and `list_files` find directories and names in the pod's shell (`podpath.UNDER`). A file's bytes come
  through `read_files` alone, which follows no link and reads nothing outside the checkout.
- A refusal names the path, the function or the lines, never the file's text."""
from __future__ import annotations

import codecs
import posixpath
import re
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from typing import NamedTuple

from magi.engagement.models import PROVIDED_EVIDENCE_DIR, is_pod_repo
from magi.exec import service as S
from magi.exec.service import ExecError, ExecService
from magi.pods.requirements import repo_identity
from magi.state.rows import pod_key

from .podpath import UNDER
from .refusal import ToolRefused

FILE_MAX = 2 * 1024 * 1024      # bytes of one repository file that are read: a larger one is not
FILES_MAX = 20                  # repository files the fix site and the cited blocks of one record may name
PARAMS_MAX = 4000               # characters of a parameter list `_signature` reads to its closing parenthesis
SHOWN = 4                       # the fix site and cited blocks a refusal names one by one

# `$1` is the pod's workspace: prints `<top directory>\t<origin remote>` of each git checkout right under it, the top
# directory relative to the workspace. One that resolves outside the workspace is none.
_CHECKOUTS = UNDER + (
    'command -v git >/dev/null 2>&1 || exit 4; w=$(realpath -- "$1") || exit 3; for d in "$w"/*/; do '
    '[ -e "$d.git" ] || continue; '
    't=$(git -c safe.directory="*" -C "$d" rev-parse --show-toplevel 2>/dev/null) && under "$w" "$t" || continue; '
    'printf "%s\\t%s\\n" "${r#"$w"/}" "$(git -c safe.directory="*" -C "$r" config --get remote.origin.url 2>/dev/null)"; '
    'done; exit 0')
# What `read_files` says of one path: no regular file there, it leaves the checkout as written, larger than FILE_MAX
# bytes, read, a symbolic link at it or on its way, among the pod's provided credentials (`plain` reads).
ABSENT, OUTSIDE, LARGE, HELD, LINKED, PROVIDED = "-", "<", ">", "+", "@", "!"

LIST_MAX = 4000                 # files of one checkout `list_files` names: a walk that finds more says so
# directories a walk does not enter: version control, dependencies, build output, tests
PRUNED = (".git", ".hg", ".svn", "node_modules", "bower_components", "vendor", "_vendor", "site-packages", ".venv",
          "venv", "__pycache__", "dist", "build", "target", "test", "tests", "__tests__", "spec")
# `$1` the workspace, `$2` a checkout, `$3` a directory in it, `$4` a size in bytes, then file-name patterns. Prints the
# checkout, how many files are larger, then the others, each ended by a NUL. Exit 3: no such checkout, 5: no such directory.
_WALK = (f'find "$d" -mindepth 1 -type d \\( {" -o ".join(f"-name {n}" for n in PRUNED)} \\) -prune '
         '-o -type f \\( "$@" \\)')
_LIST = UNDER + (
    'w=$(realpath -- "$1") && under "$w" "$2" && b=$r && [ -d "$b" ] || exit 3; '
    'case $3 in /*) p=$3;; *) p=$b/$3;; esac; at_or_under "$b" "$p" && d=$r && [ -d "$d" ] || exit 5; '
    'm=$4; shift 4; n=$#; for g in "$@"; do set -- "$@" -o -iname "$g"; done; shift $((n + 1)); '
    f'printf "%s\\n" "$b"; {_WALK} -size +"$m"c -print0 2>/dev/null | tr -cd "\\000" | wc -c; '
    f'{_WALK} ! -size +"$m"c -print0 2>/dev/null | LC_ALL=C sort -z | head -z -n {LIST_MAX + 1}; exit 0')

_H = r"[ \t]"
_NAME = r"[A-Za-z_$~][\w$-]*[?!]?"
# The function of a fix site: a name, qualified or not (`Class.method`, `Class::method`, `Class#method`), or a route
# by its path (`/login`).
_FUNCTION = re.compile(rf"(?:{_NAME}(?:\.|::|#))*{_NAME}|/\S*")
_LINES = re.compile(r"L?\d[\dL,:–-]*")         # a fix site's function that is a line or a range of lines
_END = r"(?![\w$?!-])"                          # after a name: it is no part of a longer one
_OPEN, _SHUT = r"""[\["`']?""", r"""[\]"`']?"""   # a quoted name: `[dbo].[name]`, "name"
_KEYWORDS = (r"def|defp|defn|defun|defmacro|defmethod|defmodule|define|function|func|fn|fun|sub|subroutine|proc|"
             r"procedure|method|macro|mixin|class|module|interface|struct|trait|enum|object|record|type|trigger|view|"
             rf"property{_H}+(?:get|let|set)")
# What follows a defined name: its parameters, its body, its base or a comment.
_FOLLOWS = (r"[({:<\[=;,@'#]|//|--|/\*|$|"
            r"(?:extends|implements|inherits|is|as|returns?|do|lib|on|struct|interface|func|map|chan)\b")
# A definition keyword and the name after it: past Go's receiver or a generic list, a `*` or `&` mark and a qualifier
# chain (`self.`, `Foo::`, `M:`, `[dbo].`).
_KEYWORD = (rf"(?<![\w$.])(?:{_KEYWORDS})\b{_H}*(?:\([^()\n]*\){_H}*)?(?:<[^<>\n]*>{_H}*)?[*&]?{_H}*"
            rf"(?:{_OPEN}[\w$]+{_SHUT}(?:<[^<>\n]*>)?(?:{_H}*(?:\.|::){_H}*|:))*"
            rf"{_OPEN}@NAME@{_END}{_SHUT}{_H}*(?:{_FOLLOWS})")
# A function as a value: a function keyword, an arrow function or `new Function`, under up to three wrapper calls
# (`asyncHandler(async (req, res) => …`).
_VALUE = (rf"(?:[\w$.]+\({_H}*){{0,3}}(?:async{_H}+)?(?:(?:function|func|fun|fn|proc|sub|lambda)\b|"
          rf"(?:<[^<>\n]*>{_H}*)?\([^()\n]*\){_H}*(?::[^=\n]*?)?=>|[\w$]+{_H}*=>|new{_H}+Function\b)")
_ASSIGNED = rf"(?<!\w)@NAME@{_END}{_H}*(?::[^=\n;(){{}}]*)?(?:=|:=|<-){_H}*{_VALUE}"      # name = function …
_PROPERTY = rf"""(?<!\w)@NAME@{_END}["']?{_H}*:{_H}*{_VALUE}"""                           # name: function …
_HEAD = rf"(?<![\w$.>:-])(?:[\w$]+(?:<[^<>\n]*>)?::)*@NAME@{_END}{_H}*(?:<[^<>\n]*>{_H}*)?\("   # name( of a signature
# What stands between a signature's `)` and its body: `const`, `throws X`, a return type, an initialiser list, on its
# line or on lines that continue it; then `{` (within two lines) or `=>`.
_BODY = re.compile(r"[^;{}\n=]*(?:\n[ \t]*(?:[:,]|->|throws\b|where\b|const\b|noexcept\b|override\b|final\b|requires\b)"
                   r"[^;{}\n=]*)*(?:(?:[ \t]*\n){0,2}[ \t]*\{|[ \t]*=>)")
_ROUTE = r"""(["'`])@NAME@\1"""                 # a route: its path as a quoted string
_WORD = r"(?<![\w$])@NAME@(?![\w$])"            # a qualifier of a name: it occurs as a word
# A word before `name(` that makes it a call, never a signature.
_CALLERS = frozenset({"return", "new", "throw", "await", "yield", "else", "case", "if", "elif", "elsif", "while",
                      "until", "unless", "for", "foreach", "switch", "match", "when", "catch", "in", "is", "not", "and",
                      "or", "do", "typeof", "instanceof", "delete", "sizeof", "range", "go", "defer", "call", "echo",
                      "print", "assert", "goto", "using", "lock", "include", "guard", "try"})
_LEAD = rf"(?:(?i:rem){_H}+|//+|/\*+|@\*+|[#';%*!<({{-][#';%*!<({{/-]*)"      # what opens a comment
# The first line of a code block that cites the repository: a comment holding only `path:line` or `path:first-last`.
_CITE = re.compile(rf"\s*(?:{_LEAD}\s*)?(?P<path>[^\s:]+):(?P<first>\d+)(?:[-–](?P<last>\d+))?\s*[*/)>}}%#@-]*\s*")


class File(NamedTuple):
    """What `read_files` says of one path, and its text when it was read (`HELD`)."""
    state: str
    text: str = ""


class Listing(NamedTuple):
    """What `_LIST` says of a directory: `HELD` and its files, relative to the checkout, or `OUTSIDE` for none inside
    it. `more`: it holds more than the `LIST_MAX` named; `large`: how many were left out for their size."""
    state: str
    paths: tuple[str, ...] = ()
    more: bool = False
    large: int = 0


@dataclass(frozen=True)
class _Site:
    """A record's fix site: the file by its `path` in the repository and the `function` it defines."""
    path: str
    function: str
    bare = False
    rule = "A fix site names a function its file defines: leave fix_site out when the patch lands in none."

    @property
    def label(self) -> str:
        return f"fix_site {self.path}:{self.function}"

    def mismatch(self, text: str) -> str | None:
        """Why file `text` is not the fix site's; None when it defines the function."""
        if _defines(text, self.function):
            return None
        return (f"{self.path} defines no `{self.function}` (a def, function, Sub, method or class of that name, or a "
                "route by its quoted path)")


@dataclass(frozen=True)
class _Cite:
    """A code block citing the repository: the lines `quoted` under a first line naming `path` and its lines `first`
    to `last`."""
    path: str
    first: int
    last: int
    quoted: tuple[str, ...]
    rule = ("A code block whose first line is path:lines quotes those lines as the file has them (spacing and blank "
            "lines aside): quote them so, correct the lines, or open a block that quotes other text with another line.")

    @property
    def bare(self) -> bool:
        """The cited name has no directory: one the repository lacks is no citation."""
        return "/" not in self.path

    @property
    def label(self) -> str:
        return f"the code block citing {self.path}:{self.first}" + (f"-{self.last}" if self.last != self.first else "")

    def mismatch(self, text: str) -> str | None:
        """Why the block is not file `text` at the lines it cites; None when it is. A line is compared as `_plain`
        leaves it, and the lines it leaves empty are passed over on both sides."""
        lines = text.split("\n")
        if lines and not lines[-1]:
            lines.pop()
        if not 1 <= self.first <= self.last:
            return f"{self.first}-{self.last} is no range of lines"
        if self.last > len(lines):
            return f"{self.path} has {len(lines)} lines"
        quoted = [q for raw in self.quoted if (q := _plain(raw))]
        held = [(k, h) for k in range(self.first, self.last + 1) if (h := _plain(lines[k - 1]))]
        for n, (q, (k, h)) in enumerate(zip(quoted, held, strict=False), 1):
            if q != h:
                return f"its code line {n} is not line {k} of {self.path}"
        if len(quoted) < len(held):
            return f"it ends before line {held[len(quoted)][0]} of {self.path}"
        if len(quoted) > len(held):
            return f"its code line {len(held) + 1} is past the lines it cites"
        return None


def _plain(line: str) -> str:
    """A line as it is compared: without the whitespace at its ends, each inner run of whitespace one space, each run
    of characters outside ASCII one placeholder (the file's encoding is not the draft's)."""
    return re.sub(r"[^\x00-\x7f]+", "\ufffd", " ".join(line.split()))


def _text(raw: bytes) -> str:
    """A source file's bytes as text: UTF-16 or UTF-8 by its byte-order mark, else UTF-8, else Windows-1252; a line
    ends at `\\n`, with or without `\\r` before it."""
    if raw.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        text = raw.decode("utf-16", errors="replace")
    else:
        try:
            text = raw.decode("utf-8-sig")
        except UnicodeDecodeError:
            text = raw.decode("cp1252", errors="replace")
    return text.replace("\r\n", "\n")


def _close(text: str, start: int) -> int:
    """The index of the `)` that closes the `(` at `start`; -1 when none does within PARAMS_MAX characters."""
    depth = 0
    for i in range(start, min(len(text), start + PARAMS_MAX)):
        if text[i] == "(":
            depth += 1
        elif text[i] == ")":
            depth -= 1
            if depth == 0:
                return i
    return -1


def _named(pattern: str, name: str) -> re.Pattern[str]:
    """`pattern`, a template holding `@NAME@`, for the name `name`: matched whatever the case, `$` ending a line."""
    return re.compile(pattern.replace("@NAME@", re.escape(name)), re.IGNORECASE | re.MULTILINE)


def _signature(text: str, name: str) -> bool:
    """Whether `text` holds `name(parameters)` and its body (`_BODY`) where it is no call: `name` starts its line or
    follows a type or a modifier, never an operator, an open parenthesis or a word that calls (`_CALLERS`)."""
    for m in _named(_HEAD, name).finditer(text):
        before = text[text.rfind("\n", 0, m.start()) + 1:m.start()].strip()
        words = [w.lower() for w in re.findall(r"[A-Za-z_]+", before)]
        if before and (re.search(r"[\w$>\]*&?)]$", before) is None or before.count("(") > before.count(")")
                       or bool(words) and (words[0] in _CALLERS or words[-1] in _CALLERS)):
            continue
        end = _close(text, m.end() - 1)
        if end >= 0 and _BODY.match(text, end + 1) is not None:
            return True
    return False


def _defines(text: str, function: str) -> bool:
    """Whether source `text` defines `function`, in any language and any case. Of a qualified name the last part is
    defined and the others occur in the text; a route (`/login`) is defined where it stands as a quoted string."""
    if function.startswith("/"):
        return _named(_ROUTE, function).search(text) is not None
    *outer, name = re.split(r"\.|::|#", function)
    if any(_named(_WORD, q).search(text) is None for q in outer):
        return False
    return any(_named(p, name).search(text) for p in (_KEYWORD, _ASSIGNED, _PROPERTY)) or _signature(text, name)


def _site(fix_site: str, repo: str) -> _Site:
    """`fix_site` as the fix site of a finding on repository `repo`: `path:function`, the path relative and the
    function a name alone (`_FUNCTION`); ToolRefused naming what it is instead."""
    path, _, function = fix_site.partition(":")
    if not path or not function:
        why = "is not path:function"
    elif path.startswith("/"):
        why = "names its file by a pod path"
    elif _LINES.fullmatch(function):
        why = "names a line"
    elif _FUNCTION.fullmatch(function) is None:
        why = "names its function by more than its name"
    else:
        return _Site(path, function)
    raise ToolRefused(f"fix_site {fix_site!r} {why}: on a target with source code a fix site is path:function, the "
                      f"file by its path in the repository {repo} and a function that file defines, by its name "
                      "(inc/_db.inc:connectCompany, app/auth.py:AuthProxy.check_key, src/Parser.cpp:Parser::parse) or a "
                      "route by its path (routes/users.js:/login); leave fix_site out when the patch lands in no "
                      "function — nothing was recorded")


def _cite(block: Sequence[str]) -> _Cite | None:
    """The citation fenced code block `block` (its lines) opens with (`_CITE`), None when its first line is none."""
    m = _CITE.fullmatch(block[0]) if block else None
    if m is None:
        return None
    first = int(m["first"])
    return _Cite(m["path"], first, int(m["last"] or first), tuple(block[1:]))


def checkouts(ex: ExecService, repo: str) -> list[str]:
    """The pod directories that hold repository `repo` (its scope value): the tree the operator placed, else every git
    checkout right under the workspace whose origin remote is `repo`. ExecError when the pod could not list them."""
    if is_pod_repo(repo):
        key = pod_key(repo)
        return [posixpath.join(ex.workspace, key)] if key else []
    code, out, err = ex.sh(_CHECKOUTS, args=[ex.workspace])
    if code != 0:
        raise ExecError(err.strip()[-200:] or f"listing the checkouts: exit {code}")
    want = repo_identity(repo)
    found = (line.partition("\t") for line in out.splitlines())
    return sorted({posixpath.join(ex.workspace, top) for top, _, origin in found
                   if top and origin.strip() and repo_identity(origin) == want})


def read_files(ex: ExecService, root: str, paths: Sequence[str], *, plain: bool = False) -> dict[str, File] | None:
    """What checkout `root` holds at each of `paths`, in one pod call; None when `root` is no directory reached without
    a link. With `plain` such a link is a ToolRefused, and a provided credential is `PROVIDED`, never read."""
    root = posixpath.normpath(root)
    if not root.startswith(ex.workspace.rstrip("/") + "/"):
        return None
    provided = posixpath.join(ex.workspace, PROVIDED_EVIDENCE_DIR)
    files: dict[str, File] = {}
    asked: dict[str, str] = {}
    for path in paths:
        full = posixpath.normpath(posixpath.join(root, path))
        if not full.startswith(root + "/"):
            files[path] = File(OUTSIDE)
        elif plain and (full + "/").startswith(provided + "/"):
            files[path] = File(PROVIDED)
        else:
            asked[path] = full
    for path, held in zip(asked, ex.read_each(list(asked.values()), limit=FILE_MAX), strict=True):
        if isinstance(held, bytes):
            files[path] = File(HELD, _text(held))
        elif isinstance(held, S.Linked | S.NoFile) and (held.at == root or root.startswith(held.at + "/")):
            if plain and isinstance(held, S.Linked):
                raise ToolRefused(f"{root} is reached through a symbolic link: not read")
            return None                                      # the checkout itself: no directory the reader reaches
        elif isinstance(held, S.Linked):
            files[path] = File(LINKED)
        elif isinstance(held, S.NoFile | S.NotRegular):
            files[path] = File(ABSENT)
        elif isinstance(held, S.OverCap):
            files[path] = File(LARGE)
        else:
            raise held
    return files


def list_files(ex: ExecService, root: str, under: str, names: Sequence[str], max_bytes: int = FILE_MAX
               ) -> Listing | None:
    """The files of checkout `root` under its directory `under` ("": all of it) whose names match one of `names`, none
    larger than `max_bytes`; None when `root` is no directory inside the workspace."""
    code, out, err = ex.sh(_LIST, args=[ex.workspace, root, under, str(max_bytes), *names])
    if code == 3:
        return None
    if code == 5:
        return Listing(OUTSIDE)
    top, _, rest = out.partition("\n")
    large, _, rest = rest.partition("\n")
    if code != 0 or not top.startswith("/") or not large.strip().isdigit():
        raise ExecError((err or out).strip()[-200:] or f"listing {root}: exit {code}")
    found = [path[len(top) + 1:] for path in rest.split("\0") if path.startswith(top + "/")]
    return Listing(HELD, tuple(found[:LIST_MAX]), len(found) > LIST_MAX, int(large))


def _problem(anchor: _Site | _Cite, held: File) -> tuple[int, str] | None:
    """Why `anchor` does not hold in a checkout that answered `held` for its file: (how far the check got, the
    reason); None when it holds, or when it is a citation of a bare name the checkout lacks."""
    if held.state == OUTSIDE:
        return 0, f"{anchor.path} is outside the repository and was not read"
    if held.state == LINKED:
        return 0, f"{anchor.path} is reached through a symbolic link and was not read"
    if held.state == ABSENT:
        return None if anchor.bare else (1, f"the repository has no file {anchor.path}")
    if held.state == LARGE:
        return 2, f"{anchor.path} is larger than {FILE_MAX >> 20} MiB and is not read"
    why = anchor.mismatch(held.text)
    return None if why is None else (3, why)


def _unheld(ex: ExecService, repo: str, anchors: Sequence[_Site | _Cite]
            ) -> tuple[list[str], list[tuple[_Site | _Cite, str]]]:
    """(the checkouts of `repo` that were read, the anchors none of them holds, each with why): of several reasons, that
    of the checkout that got furthest with it."""
    left = list(anchors)
    why: dict[_Site | _Cite, tuple[int, str]] = {}
    read: list[str] = []
    for root in checkouts(ex, repo):
        files = read_files(ex, root, list(dict.fromkeys(a.path for a in left))) if left else None
        if files is None:
            continue
        read.append(root)
        still = []
        for a in left:
            problem = _problem(a, files[a.path])
            if problem is None:
                continue
            still.append(a)
            if a not in why or problem[0] > why[a][0]:
                why[a] = problem
        left = still
    return read, [(a, why[a][1]) for a in left] if read else []


def _no_checkout(ex: ExecService, repo: str) -> str:
    where = (f"{repo} is no directory inside the pod's workspace" if is_pod_repo(repo) else
             f"the pod holds no checkout of {repo} (a git clone right under {ex.workspace} whose origin remote is it)")
    return (f"{where}, so the fix site and the cited code could not be checked. Record once the source is there, or "
            "without fix_site and with no path:lines first line on a code block")


_FENCE = re.compile(r"\s*(```|~~~)")


def draft_lines(text: str) -> Iterator[tuple[str, str]]:
    """Each line of a draft with what it is: "fence", a line that opens or closes a fenced code block (``` or ~~~
    after any indentation: the first opens a block, the next closes it), "code", a line inside one, or "text"."""
    fenced = False
    for line in text.splitlines():
        if _FENCE.match(line) is not None:
            fenced = not fenced
            yield line, "fence"
        else:
            yield line, "code" if fenced else "text"


def _blocks(text: str) -> list[list[str]]:
    """The lines inside each fenced code block of a draft, in the draft's order (one never closed runs to its end)."""
    out: list[list[str]] = []
    opened = False
    for line, kind in draft_lines(text):
        if kind == "fence":
            opened = not opened
            if opened:
                out.append([])
        elif kind == "code":
            out[-1].append(line)
    return out


def unborne(ex: ExecService, repo: str, fix_site: str | None, draft: str) -> str | None:
    """Why the repository `repo` in the pod does not bear out the `fix_site` of a finding or the code its `draft` cites,
    None when it does. With no checkout in the pod, a citation of a bare name (`_Cite.bare`) is none."""
    anchors: list[_Site | _Cite] = [_site(fix_site, repo)] if fix_site is not None else []
    anchors += [c for b in _blocks(draft) if (c := _cite(b)) is not None]
    anchors = list(dict.fromkeys(anchors))
    if not anchors:
        return None
    if (named := len({a.path for a in anchors})) > FILES_MAX:
        return (f"the fix site and the cited code blocks name {named} files of the repository and at most {FILES_MAX} "
                "are read: cite fewer files")
    roots, unheld = _unheld(ex, repo, anchors)
    if not roots and not all(a.bare for a in anchors):
        return _no_checkout(ex, repo)
    if not unheld:
        return None
    shown = "; ".join(f"{a.label}: {why}" for a, why in unheld[:SHOWN])
    more = f"; and {len(unheld) - SHOWN} more" if len(unheld) > SHOWN else ""
    rules = " ".join(dict.fromkeys(a.rule for a, _ in unheld))
    return f"{shown}{more} (the repository is read at {', '.join(roots)}). {rules}"


def check(ex: ExecService, repo: str, fix_site: str | None, draft: str = "") -> None:
    """Refuse (ToolRefused) the record of a finding the repository does not bear out (`unborne`), or could not be read
    for."""
    try:
        why = unborne(ex, repo, fix_site, draft)
    except ExecError as e:
        raise ToolRefused(f"the repository {repo} could not be read (the pod did not answer: {str(e)[:160]}): nothing "
                          "was recorded — call record_finding again") from None
    if why is not None:
        raise ToolRefused(f"nothing was recorded — {why}")
