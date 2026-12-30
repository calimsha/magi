"""A code audit's project venv: the audited repository's own requirements, read from a file committed in its checkout in
the pod (docs/provisioning.md, "A code audit's project venv"). Only packages of PyPI by name are taken, never another
index, a URL, a path or an option. They are checked when the file is read, and again before they are installed."""
from __future__ import annotations

import base64
import binascii
import posixpath
import re
import tomllib
from collections.abc import Callable, Iterable, Iterator, Sequence
from dataclasses import dataclass, field

PROJECT_ROOT = "/workspace"          # in the pod: a project venv's checkout is a directory right under it
PYPI_INDEX = "https://pypi.org/simple/"   # the one index a project install names
PYPI_HOSTS = ("pypi.org", "files.pythonhosted.org")
REQUIREMENTS_MAX = 300               # requirements one project install may carry
PROJECT_FILES_MAX = 10               # committed files one request reads
PROJECT_FILE_MAX = 256 * 1024        # bytes; a bigger file refuses the request
REFUSALS_SHOWN = 12                  # refused requirements a refusal names one by one
_PROJECT_FILE_RE = re.compile(r"[A-Za-z0-9._-]+\.(?:txt|in)|pyproject\.toml")
_PATH_PART_RE = re.compile(r"[A-Za-z0-9._-]+")
_PEP_NAME = r"[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?"
_PEP_VERSION = (r"v?(?:[0-9]+!)?[0-9]+(?:\.[0-9]+)*(?:\.\*|(?:[-_.]?(?:a|b|c|rc|alpha|beta|pre|preview)[-_.]?[0-9]*)?"
                r"(?:-[0-9]+|[-_.]?(?:post|rev|r)[-_.]?[0-9]*)?(?:[-_.]?dev[-_.]?[0-9]*)?)")
_PEP_CLAUSE = rf"(?:~=|==|!=|<=|>=|<|>)\s*{_PEP_VERSION}"
_PEP_CLAUSES = rf"{_PEP_CLAUSE}(?:\s*,\s*{_PEP_CLAUSE})*"
# A requirement by name (PEP 508): a name, extras, clauses of public versions, a marker. It has no `@`, `/`, `:` or `$`,
# so pip reads no URL, path or substitution in it. A name like `foo.zip` passes here: `pypi_requirement` leaves it no
# dot.
REQUIREMENT_RE = re.compile(
    rf"\s*(?P<name>{_PEP_NAME})\s*(?:\[\s*(?P<extras>{_PEP_NAME}(?:\s*,\s*{_PEP_NAME})*)?\s*\])?"
    rf"\s*(?P<spec>\(\s*{_PEP_CLAUSES}\s*\)|{_PEP_CLAUSES})?\s*(?:;\s*(?P<marker>[A-Za-z0-9_ .'\"<>=!~(),*-]+))?\s*",
    re.IGNORECASE)
_EXTRAS_SUFFIX_RE = re.compile(rf"(?P<path>.*?)(?:\[\s*(?P<extras>{_PEP_NAME}(?:\s*,\s*{_PEP_NAME})*)\s*\])?")
_ARCHIVE_RE = re.compile(r"\.(?:zip|whl|tar|tgz|tbz|txz|tlz|gz|bz2|xz|lz|lzma)$", re.IGNORECASE)
_SCHEME_RE = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*:")
_VCS_RE = re.compile(r"(?:git|hg|svn|bzr)\+", re.IGNORECASE)
_HASH_VALUE_RE = re.compile(r"[A-Za-z0-9]+:[0-9a-fA-F]+")
_COMMENT_RE = re.compile(r"(?:^|\s+)#.*$")
_MARKER_TOKEN_RE = re.compile(r"\s*('[^']*'|\"[^\"]*\"|[A-Za-z_]+|===|==|!=|~=|<=|>=|<|>|\(|\))")
_MARKER_WORDS = frozenset({"python_version", "python_full_version", "os_name", "sys_platform", "platform_release",
                           "platform_system", "platform_version", "platform_machine",
                           "platform_python_implementation", "implementation_name", "implementation_version", "extra",
                           "and", "or", "in", "not"})
_OPTION_WHY = {"-c": "a constraints file", "--constraint": "a constraints file", "-i": "another index",
               "--index-url": "another index", "--extra-index-url": "another index", "--no-index": "an index option",
               "-f": "a find-links location", "--find-links": "a find-links location",
               "--trusted-host": "a trusted host"}
# Prints the top directory and the origin remote of checkout `$1`, then for each path after it `= <path>` and its
# content in base64, `- <path>` when HEAD holds no regular file there, or `> <path>` when the file is too large. It
# reads the object store, never the work tree, so it follows no link and sees no edit that is not committed.
PROJECT_READ = r"""
cd -- "$1" 2>/dev/null || exit 3
g() { git -c safe.directory='*' "$@"; }
top=$(g rev-parse --show-toplevel 2>/dev/null) || exit 4
printf '%s\n%s\n' "$top" "$(g config --get remote.origin.url 2>/dev/null)"
[ "$top" = "$1" ] || exit 0
shift
for f in "$@"; do
  case $(g ls-tree HEAD -- "$f" 2>/dev/null | cut -c1-6) in
    100644|100755) ;;
    *) printf -- '- %s\n' "$f"; continue ;;
  esac
  if [ "$(g cat-file -s "HEAD:$f")" -gt @MAX@ ]; then printf '> %s\n' "$f"; continue; fi
  printf '= %s\n' "$f"
  g cat-file blob "HEAD:$f" | base64 | tr -d '\n'
  echo
done
""".replace("@MAX@", str(PROJECT_FILE_MAX))
PodSh = Callable[[Sequence[str]], tuple[int, str, str]]   # runs PROJECT_READ in the pod with these arguments


class ProjectRefused(ValueError):
    """A project request that installs nothing, with the reason."""


@dataclass(frozen=True)
class ProjectVenv:
    """An install of a project's requirements into the venv of its checkout."""
    project: str                    # the pod path of the requirement file, in a checkout right under PROJECT_ROOT
    requirements: tuple[str, ...]   # as `pypi_requirement` writes them

    @property
    def venv(self) -> str:
        return f"{PROJECT_ROOT}/venv-{self.project.split('/')[2]}"


def _norm(name: str) -> str:
    """A name of a project or an extra as the index knows it (PEP 503)."""
    return re.sub(r"[-_.]+", "-", name).lower()


def _marker_ok(marker: str) -> bool:
    """Whether `marker` is made of the tokens of a PEP 508 marker alone."""
    text, pos = marker.rstrip(), 0
    while pos < len(text):
        m = _MARKER_TOKEN_RE.match(text, pos)
        if m is None or (m[1][0].isalpha() or m[1][0] == "_") and m[1] not in _MARKER_WORDS:
            return False
        pos = m.end()
    return pos > 0


def pypi_requirement(text: str) -> str | None:
    """`text` as a PyPI requirement by name, written one way, or None when it is not one. The name is normalised and
    holds no dot, so pip cannot take it for a file."""
    m = REQUIREMENT_RE.fullmatch(text)
    if m is None or (m["marker"] is not None and not _marker_ok(m["marker"])):
        return None
    extras = list(dict.fromkeys(_norm(e.strip()) for e in (m["extras"] or "").split(",") if e.strip()))
    spec = re.sub(r"\s+", "", m["spec"] or "").removeprefix("(").removesuffix(")")
    marker = " ".join((m["marker"] or "").split())
    return (_norm(m["name"]) + (f"[{','.join(extras)}]" if extras else "") + spec
            + (f"; {marker}" if marker else ""))


def project_path_refusal(project: str) -> str | None:
    """Why `project` cannot name the requirement file of a project install, None when it can."""
    parts = project.split("/")[2:] if project.startswith(PROJECT_ROOT + "/") else []
    if (posixpath.normpath(project) != project or len(parts) < 2
            or any(p in (".", "..") or not _PATH_PART_RE.fullmatch(p) for p in parts)
            or not _PROJECT_FILE_RE.fullmatch(parts[-1])):
        return (f"project {project[:120]!r}: name the requirements file (*.txt, *.in) or the pyproject.toml of your "
                f"repository's checkout by its pod path, {PROJECT_ROOT}/<checkout>/requirements.txt")
    return None


def project_venv(project: str, requirements: Sequence[str]) -> tuple[ProjectVenv | None, str | None]:
    """(the install of `requirements` read from `project`, why there is none). It trusts nothing the caller read: the
    path and each requirement are checked here, and a requirement has to be in `pypi_requirement`'s form already."""
    if why := project_path_refusal(project):
        return None, why
    reqs = list(dict.fromkeys(requirements))
    if not reqs:
        return None, "requirements: none given"
    if len(reqs) > REQUIREMENTS_MAX:
        return None, f"requirements: at most {REQUIREMENTS_MAX} per project install ({len(reqs)} given)"
    if bad := [r for r in reqs if pypi_requirement(r) != r]:
        return None, (f"not a PyPI requirement by name: {', '.join(repr(r[:80]) for r in bad[:5])} (never an "
                      "option, index, URL, VCS reference or path)")
    return ProjectVenv(project, tuple(reqs)), None


def project_commands(plan: ProjectVenv) -> list[list[str]]:
    """The commands of a project install in the pod, with PYPI_INDEX as the only index. `--isolated` keeps pip from its
    variables; the caller has to set PIP_CONFIG_FILE=/dev/null to keep it from its configuration files."""
    return [["python3", "-m", "venv", plan.venv],
            [f"{plan.venv}/bin/python", "-m", "pip", "install", "--isolated", "--no-input", "--disable-pip-version-check",
             "--index-url", PYPI_INDEX, "--", *plan.requirements]]


def repo_identity(value: str) -> str:
    """The repository a scope value or a git remote names, written one way: `https://github.com/Org/App.git`,
    `git@github.com:org/app` and `github.com/org/app` are the same."""
    s = value.strip().lower()
    if m := re.match(r"[a-z][a-z0-9+.-]*://", s):
        s = s[m.end():]
    head, _, tail = s.partition("/")
    head = head.rsplit("@", 1)[-1]
    if ":" in head:                         # host:port of a URL, or host:path of an scp-like remote
        host, _, after = head.partition(":")
        head = host if not after or after.isdigit() else f"{host}/{after}"
    return f"{head}/{tail}".rstrip("/").removesuffix(".git").rstrip("/")


def read_project(project: str, repo: str, sh: PodSh) -> ProjectVenv:
    """The requirements of file `project`, read in the pod through `sh`. ProjectRefused unless its checkout is a clone
    of `repo`, the audited repository, by its origin remote."""
    if why := project_path_refusal(project):
        raise ProjectRefused(why)
    parts = project.split("/")[2:]
    checkout, rel = posixpath.join(PROJECT_ROOT, parts[0]), "/".join(parts[1:])
    top, origin, texts = _checkout_read(sh, checkout, [rel])
    if top != checkout:
        raise ProjectRefused(f"{checkout} is not the top directory of a git checkout"
                             + (f" (its checkout is {top})" if top else ""))
    if not origin or repo_identity(origin) != repo_identity(repo):
        raise ProjectRefused(f"{checkout} is {f'a clone of {origin}' if origin else 'a checkout without an origin remote'}"
                             f", not of {repo}, the repository you audit")

    def read(path: str) -> str | None:
        if path not in texts:
            texts.update(_checkout_read(sh, checkout, [path])[2])
        return texts.get(path)
    return ProjectVenv(project, tuple(requirement_set(checkout, rel, read)))


def _checkout_read(sh: PodSh, checkout: str, paths: Sequence[str]) -> tuple[str, str, dict[str, str | None]]:
    """(the top directory, the origin remote, path → its committed text or None for no regular file) of `checkout`."""
    code, out, err = sh([checkout, *paths])
    if code == 3:
        raise ProjectRefused(f"{checkout} is not a directory in the pod")
    if code == 4:
        raise ProjectRefused(f"{checkout} is not a git checkout")
    if code != 0:
        raise ProjectRefused(f"{checkout} could not be read (exit {code}: {err.strip()[:160]})")
    lines = out.split("\n")
    top, origin = (lines + ["", ""])[:2]
    texts: dict[str, str | None] = {}
    rest = iter(lines[2:])
    for line in rest:
        mark, _, path = line.partition(" ")
        if mark == ">":
            raise ProjectRefused(f"{checkout}/{path} is larger than {PROJECT_FILE_MAX >> 10} KiB")
        if mark == "=":
            try:
                texts[path] = base64.b64decode(next(rest, ""), validate=True).decode("utf-8", errors="replace")
            except (binascii.Error, ValueError):
                raise ProjectRefused(f"{checkout}/{path} could not be read") from None
        elif mark == "-":
            texts[path] = None
    return top.strip(), origin.strip(), texts


def _lines(text: str) -> Iterator[tuple[int, str]]:
    """The logical lines of a requirements file, without comments and blank lines, each with the number of its first
    line."""
    buf, start = "", 0
    for n, raw in enumerate(text.splitlines(), 1):
        line = _COMMENT_RE.sub("", raw)
        start = start if buf else n
        if line.endswith("\\"):
            buf += line[:-1] + " "
            continue
        buf += line
        if buf.strip():
            yield start, buf.strip()
        buf = ""
    if buf.strip():
        yield start, buf.strip()


def _requirement(value: str, home: str, checkout: str) -> tuple[str, str, str]:
    """What requirement `value` names: ("pypi", the requirement, ""), ("local", a directory of `checkout`, its extras)
    or ("refused", why, ""). A relative path starts from `home`, where pip would run."""
    v = value.strip()
    if "$" in v:
        return "refused", "an environment variable (pip would substitute it)", ""
    if _VCS_RE.match(v):
        return "refused", "a VCS requirement", ""
    if _SCHEME_RE.match(v):
        return "refused", "a URL", ""
    if "@" in v:
        return "refused", "a direct reference (name @ URL)", ""
    m = _EXTRAS_SUFFIX_RE.fullmatch(v)
    path, extras = (m["path"], m["extras"] or "") if m else (v, "")
    if path.startswith((".", "/", "~")) or "/" in path or "\\" in path:
        target = posixpath.normpath(posixpath.join(home, path))
        inside = posixpath.relpath(target, checkout) if target.startswith(checkout + "/") or target == checkout else ""
        if not inside or any(p == ".." or not _PATH_PART_RE.fullmatch(p) for p in inside.split("/")):
            return "refused", "a path outside the audited checkout", ""
        if _ARCHIVE_RE.search(path):
            return "refused", "a file", ""
        return "local", inside, extras
    if _ARCHIVE_RE.search(path):
        return "refused", "a file", ""
    spec = pypi_requirement(v)
    return ("pypi", spec, "") if spec is not None else ("refused", "not a requirement by name", "")


def _pyproject(text: str, extras: Iterable[str]) -> list[str] | None:
    """The dependencies a pyproject.toml declares statically, with those of `extras`. None when it is not TOML, has no
    `[project]` table or declares them dynamic."""
    try:
        project = tomllib.loads(text).get("project")
    except tomllib.TOMLDecodeError:
        return None
    if not isinstance(project, dict) or "dependencies" in (project.get("dynamic") or []):
        return None
    own = _norm(str(project.get("name") or ""))
    optional = {_norm(str(k)): v for k, v in (project.get("optional-dependencies") or {}).items()}
    found = [str(d) for d in project.get("dependencies") or []]
    todo, done = [_norm(e) for e in extras], set()
    while todo:
        extra = todo.pop()
        if extra in done:
            continue
        done.add(extra)
        for dep in map(str, optional.get(extra) or []):
            m = REQUIREMENT_RE.fullmatch(dep)
            if m is not None and own and _norm(m["name"]) == own:       # on the project itself: it adds its extras
                todo.extend(_norm(e) for e in (m["extras"] or "").split(",") if e.strip())
            else:
                found.append(dep)
    return found


def requirement_set(checkout: str, rel: str, read: Callable[[str], str | None]) -> list[str]:
    """The PyPI requirements that file `rel` of `checkout` names, each once, with those of its `-r` lines and of the
    checkout's own projects. ProjectRefused for anything else it names. `read` gives a path's committed text."""
    reading = _Reading(checkout, rel, read)
    if posixpath.basename(rel) == "pyproject.toml":
        reading.pyproject_file()
    else:
        reading.requirements_file(rel)
        reading.local_projects()
    return reading.settled()


@dataclass
class _Reading:
    """The state of a `requirement_set` call."""
    checkout: str
    rel: str
    read: Callable[[str], str | None]
    home: str = field(init=False)                                   # the pod directory of `rel`, where pip would run
    found: dict[str, None] = field(default_factory=dict)            # the requirements, in order
    refused: list[str] = field(default_factory=list)                # each with its file and line
    files: list[str] = field(default_factory=list)                  # those read
    local: dict[str, list[str]] = field(default_factory=dict)       # a directory of the checkout → its extras named

    def __post_init__(self) -> None:
        self.home = posixpath.normpath(posixpath.join(self.checkout, posixpath.dirname(self.rel)))

    def text_of(self, path: str, *, needed: bool = True) -> str | None:
        if path not in self.files:
            if len(self.files) >= PROJECT_FILES_MAX:
                raise ProjectRefused(f"{self.checkout}/{self.rel} reads more than {PROJECT_FILES_MAX} files")
            self.files.append(path)
        text = self.read(path)
        if text is None and needed:
            raise ProjectRefused(f"{self.checkout}/{path} is not a regular file committed at the checkout's HEAD")
        return text

    def refuse(self, where: str, line: str, why: str) -> None:
        self.refused.append(f"{where} {line[:80]!r}: {why}")

    def take(self, where: str, value: str, line: str, *, editable: bool = False) -> None:
        kind, what, extras = _requirement(value, self.home, self.checkout)
        if kind == "local":
            self.local.setdefault(what, []).extend(e for e in extras.split(",") if e.strip())
        elif kind == "pypi" and not editable:
            self.found.setdefault(what)
        else:
            self.refuse(where, line,
                        what if kind == "refused" else "an editable install of a project not in the checkout")

    def include(self, where: str, current: str, value: str, line: str) -> None:
        if _SCHEME_RE.match(value) or "$" in value:
            self.refuse(where, line, "an include that is not a file of the checkout")
            return
        target = (value.removeprefix(self.checkout + "/") if value.startswith("/")
                  else posixpath.normpath(posixpath.join(posixpath.dirname(current), value)))
        parts = target.split("/")
        if target.startswith("/") or any(p in ("", ".", "..") or not _PATH_PART_RE.fullmatch(p) for p in parts):
            self.refuse(where, line, "an include outside the checkout")
        elif target not in self.files:
            self.requirements_file(target)

    def requirements_file(self, path: str) -> None:
        for n, line in _lines(self.text_of(path) or ""):
            where = f"{path}:{n}"
            if "$" in line:
                self.refuse(where, line, "an environment variable (pip would substitute it)")
            elif line.startswith("-"):
                self.option(where, path, line)
            else:
                self.requirement_line(where, line)

    def option(self, where: str, path: str, line: str) -> None:
        first, *rest = line.split()
        if first.startswith("--"):
            opt, eq, value = first.partition("=")
            value = value if eq else " ".join(rest)
        else:
            opt, value = first[:2], first[2:] or " ".join(rest)
        if opt in ("-r", "--requirement"):
            self.include(where, path, value.strip(), line)
        elif opt in ("-e", "--editable"):
            self.take(where, value, line, editable=True)
        else:
            self.refuse(where, line, _OPTION_WHY.get(opt, "an option this install does not take"))

    def requirement_line(self, where: str, line: str) -> None:
        tokens = line.split()
        cut = next((i for i, t in enumerate(tokens) if t.startswith("-")), len(tokens))
        opts = tokens[cut:]
        while opts:                       # of pip's options for one requirement only `--hash` is taken, and dropped
            opt = opts.pop(0)
            if opt.startswith("--hash=") and _HASH_VALUE_RE.fullmatch(opt.removeprefix("--hash=")):
                continue
            if opt == "--hash" and opts and _HASH_VALUE_RE.fullmatch(opts[0]):
                opts.pop(0)
                continue
            self.refuse(where, line, f"an option this install does not take ({opt[:40]})")
            return
        self.take(where, " ".join(tokens[:cut]), line)

    def pyproject_file(self) -> None:
        """Take the static dependencies of `rel`, a pyproject.toml. ProjectRefused when it declares none."""
        deps = _pyproject(self.text_of(self.rel) or "", ())
        if deps is None:
            raise ProjectRefused(f"{self.checkout}/{self.rel} declares no static dependencies ([project] "
                                 "dependencies): name a requirements file of the repository instead")
        for dep in deps:
            self.take(f"{self.rel} dependency", dep, dep)

    def local_projects(self) -> None:
        """Take the static dependencies of each directory of the checkout that a line named."""
        for directory, extras in list(self.local.items()):
            own = posixpath.join(directory, "pyproject.toml").removeprefix("./")
            text = self.text_of(own, needed=False)
            for dep in (_pyproject(text, extras) if text is not None else None) or []:
                self.take(f"{own} dependency", dep, dep)

    def settled(self) -> list[str]:
        """The requirements found. ProjectRefused when one was refused, when there is none and past REQUIREMENTS_MAX."""
        if self.refused:
            extra = len(self.refused) - REFUSALS_SHOWN
            more = f"; and {extra} more" if extra > 0 else ""
            raise ProjectRefused(f"{self.checkout}/{self.rel}: nothing requested, as it names what is not a requirement "
                                 f"by name from PyPI: {'; '.join(self.refused[:REFUSALS_SHOWN])}{more}. The project "
                                 "install takes the repository's own PyPI requirements by name only: ask for what you "
                                 "need instead with gate_request(kind=\"operator\")")
        if not self.found:
            raise ProjectRefused(f"{self.checkout}/{self.rel} names no requirement to install")
        if len(self.found) > REQUIREMENTS_MAX:
            raise ProjectRefused(f"{self.checkout}/{self.rel} names {len(self.found)} requirements: at most "
                                 f"{REQUIREMENTS_MAX} per project install")
        return list(self.found)
