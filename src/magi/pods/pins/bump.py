"""Moving a pin to another release, in its manifest entry (docs/provisioning.md, "Maintaining the pins").

- A new sha256 is written only as the entry's `provenance` allows. A checksum file or a digest it names is read before
  the download, which then has to match it. A digest the listing publishes has to match whatever the provenance says.
- A commit pin moves to the commit that its new release's tag names, without a download.
- What was downloaded is never run, and nothing is committed or installed.
- A version is written only when it is a version token (`VERSION_RE`), never shell or YAML text.
- One bump runs at a time. The manifest is replaced in one rename, with the install lock held too."""
from __future__ import annotations

import contextlib
import fcntl
import hashlib
import os
import re
import stat
from collections.abc import Collection, Iterator, Mapping
from dataclasses import dataclass
from functools import partial
from pathlib import Path

from magi.fileio import flock_within, private_dir, write_atomic

from ..provisioning import INSTALL_LOCK, MANIFEST, PROVISION_SCRIPT, ToolSpec, manifest
from .script import (
    _NOTED,
    PROVENANCES,
    Pin,
    Refused,
    _upstream,
    download,
    installers,
    provenance,
    read_pin,
    source,
)
from .upstream import Get, Release, Source, _file, fetch

FILES = (MANIFEST,)                   # what a bump rewrites
BUMP_LOCK = Path(".magi") / "pins.lock"       # under the repo: the flock of the running bump
BUMP_WAIT = 5.0                       # seconds a bump waits for another bump, or an install, before it is refused
ARTIFACT_MAX = 2**30                  # bytes of a download; the CodeQL bundle, the largest, has about 700 MB
VERSION_RE = re.compile(r"[0-9][0-9A-Za-z._+-]{0,63}")
_LISTED_BY = {"github": "the sha256 GitHub lists", "rubygems": "the sha256 the rubygems index lists",
              "dotnet": "the vendor's sha512 in releases.json"}   # how a bump names a listing's digest


class UnknownTool(Refused):
    """An id that is no manifest entry."""


@dataclass(frozen=True)
class Hashed:
    """The sha256 a hashed pin moves to."""
    sha256: str
    url: str | None             # of the file; None: no download, the hash is the listing's
    size: int | None            # bytes
    vouched: tuple[str, ...]    # what vouches for the hash, in words


@dataclass(frozen=True)
class Bumped:
    """What a bump came to. A commit pin whose tag names another commit moves with `old` and `new` the same."""
    id: str
    old: str
    new: str
    hashed: Hashed | None = None        # None: the pin has no hash
    prerelease: bool = False            # `new` is no stable release
    files: tuple[Path, ...] = ()        # those rewritten; empty: nothing was written
    unhashed: str = ""                  # `pip`, `npm` or `venv` for a pin that is a version alone
    commit: str = ""                    # of a commit pin, with its `tag`
    tag: str = ""


def bump(repo: Path, tool: str, to: str | None = None, *, force: bool = False) -> Bumped:
    """Move the pin of `tool` to `to`, by default the latest stable release. `force` takes a pre-release, a draft or a
    yanked release. A Refused or a FetchError has written nothing."""
    with _locked(repo / BUMP_LOCK, f"another bump is running in this checkout ({BUMP_LOCK} is held)"):
        return _bump(repo, tool, to, force)


def _bump(repo: Path, tool: str, to: str | None, force: bool) -> Bumped:
    if not stat.S_ISREG(os.lstat(repo / MANIFEST).st_mode):
        raise Refused(f"{MANIFEST} is not a regular file of the checkout: a bump rewrites only those")
    spec = _entry(repo, tool)
    script = (repo / PROVISION_SCRIPT).read_text(encoding="utf-8")
    pin = read_pin(spec)
    if pin.version is None and pin.shape == "commit":
        raise Refused(f"{tool} is pinned to a commit of no tag ({pin.shown}): it moves by hand")
    if pin.version is None:
        raise Refused(f"{tool}'s libraries are pinned at several versions: they move by hand")
    src = source(spec, pin, script)
    hosts = (*spec.hosts, src.host)
    get = partial(fetch, hosts=hosts)
    release = _target(src, get, to, force)
    if pin.shape == "commit":
        commit = src.commit(get, release.version)
        if (release.version, commit) == (pin.version, pin.value):
            return Bumped(tool, pin.version, release.version)
        _rewrite(repo, spec, pin, release.version, commit)
        return Bumped(tool, pin.version, release.version, None, not release.stable, FILES,
                      commit=commit, tag=f"{pin.prefix}{release.version}")
    if release.version == pin.version:
        return Bumped(tool, pin.version, release.version)
    hashed = _hash(src, spec, release, script, hosts) if pin.shape == "release" else None
    _rewrite(repo, spec, pin, release.version, hashed.sha256 if hashed else None)
    unhashed = "" if hashed else "venv" if spec.method == "venv" else "npm" if "@" in pin.value else "pip"
    return Bumped(tool, pin.version, release.version, hashed, not release.stable, FILES, unhashed)


@contextlib.contextmanager
def _locked(lock: Path, busy: str) -> Iterator[None]:
    """The flock of `lock` held for the block. Refused, saying `busy`, after BUMP_WAIT. A bump takes BUMP_LOCK, then the
    install lock; an install takes only its own, so the two cannot wait for each other."""
    private_dir(lock.parent)
    with contextlib.ExitStack() as held:
        try:
            held.enter_context(flock_within(lock, fcntl.LOCK_EX, BUMP_WAIT, flags=os.O_NOFOLLOW))
        except TimeoutError:
            raise Refused(f"{busy}: try again once it ends") from None
        yield


def _entry(repo: Path, tool: str) -> ToolSpec:
    spec = manifest(repo / MANIFEST).get(tool)
    if spec is None:
        raise UnknownTool(f"{tool[:60]!r} is no entry of {MANIFEST}")
    if spec.method == "apt":
        raise Refused(f"{tool} is an apt entry: Debian's packages, with no pin to move")
    _upstream(spec)
    return spec


def _target(src: Source, get: Get, to: str | None, force: bool) -> Release:
    """The release a bump moves to: `to` as the upstream lists it, else the latest stable one."""
    if to is None:
        found = src.latest(src.releases(get))
        if found is None:
            raise Refused(f"{src.kind} {src.value} lists no stable release")
    else:
        wanted = to[1:] if to[:1] == "v" and to[1:2].isdigit() else to
        if not VERSION_RE.fullmatch(wanted):
            raise Refused(f"{to[:80]!r} is no version ({VERSION_RE.pattern})")
        found = next(iter(src.releases(get, wanted)), None)
        if found is None:
            raise Refused(f"{src.kind} {src.value} lists no release {wanted}")
        if not found.stable and not force:
            raise Refused(f"{wanted} is a pre-release, a draft or yanked on {src.kind} {src.value}: --force takes it")
    if not VERSION_RE.fullmatch(found.version):
        raise Refused(f"{found.version[:80]!r} is no version this bump writes ({VERSION_RE.pattern})")
    return found


def _hash(src: Source, spec: ToolSpec, release: Release, script: str, hosts: Collection[str]) -> Hashed:
    """The sha256 a hashed pin moves to, of the file the script downloads. What can refuse it without the file does so
    before the download."""
    need = _need(spec)
    found = download(installers(script).get(spec.id.replace("-", "_"), ""))
    if found is None:
        return _from_listing(src, release, need)
    url, sums = found.at(release.version)
    expected = _expected(src, release, _file(url), need, sums, hosts)
    data = fetch(url, hosts, ARTIFACT_MAX)
    vouched = [_matched(_file(url), data, *e) for e in expected]
    if need is None:
        vouched.insert(0, "recorded from this download" + ("" if vouched else
                                                            ": nothing but the download vouches for it"))
    return Hashed(hashlib.sha256(data).hexdigest(), url, len(data), tuple(vouched))


def _need(spec: ToolSpec) -> str | None:
    """What the entry's `provenance` says vouches for its hash, as PROVENANCES has it. Refused for an unknown one."""
    form = provenance(spec.provenance or "")
    if form is None:
        noted = ", ".join(f"`{form}`" for form in _NOTED)
        whole = " or ".join(f"`{form}`" for form in PROVENANCES if form not in _NOTED)
        raise Refused(f"{MANIFEST}: {spec.id}'s provenance `{spec.provenance}` is none a bump knows: it is one of "
                      f"{noted} (alone or with a note in parentheses), or exactly {whole}")
    return PROVENANCES[form]


def _expected(src: Source, release: Release, name: str, need: str | None, sums: str | None,
              hosts: Collection[str]) -> list[tuple[str, str, str]]:
    """What the download of file `name` must hash to, as (algorithm, hex digest, whose it is). Refused when the
    listing's digest is malformed, whatever the provenance, or when the one the provenance names is missing."""
    listed = release.digests.get(name)
    if listed is not None and listed.hexed is None:
        raise Refused(f"{src.kind} {src.value} publishes a malformed {listed.algo} for {name}: "
                      f"{listed.published[:140]!r}")
    if need in ("sha256", "sha512") and (listed is None or listed.algo != need):
        raise Refused(f"{src.kind} {src.value} publishes no {need} for {name}, which the pin's provenance says vouches "
                      "for it")
    out = [] if listed is None or listed.hexed is None else [
        (listed.algo, listed.hexed, f"{_LISTED_BY.get(src.kind, f'the {listed.algo} {src.kind} lists')} for {name}")]
    if need == "file":
        out.insert(0, ("sha256", _vendor_record(sums, name, hosts), f"the vendor's checksum file at {sums}"))
    return out


def _matched(name: str, data: bytes, algo: str, want: str, whose: str) -> str:
    """Check that the `algo` digest of `data` is `want`, as `whose` says, and return that in words. Refused when not."""
    got = hashlib.new(algo, data).hexdigest()
    if got != want:
        raise Refused(f"{name}: its {algo} is {got}, and {whose} says {want}")
    return f"checked against {whose}"


def _from_listing(src: Source, release: Release, need: str | None) -> Hashed:
    """The hash of a pin the script installs from no URL of its own, as `gem fetch` does: the one sha256 the listing
    publishes, when the pin's provenance names it."""
    shas = [(name, digest) for name, digest in release.digests.items() if digest.algo == "sha256"]
    if need != "sha256" or len(shas) != 1:
        raise Refused(f"the installer downloads from no URL of its own, and {src.kind} {src.value} publishes no one "
                      f"sha256 for {release.version} that the pin's provenance names")
    name, digest = shas[0]
    if digest.hexed is None:
        raise Refused(f"{src.kind} {src.value} publishes a malformed sha256 for {name}: {digest.published[:140]!r}")
    whose = _LISTED_BY.get(src.kind, f"the sha256 {src.kind} lists")
    return Hashed(digest.hexed, None, None,
                  (f"{whose} for {name} (no download here: the install checks the file against it)",))


_GNU_SUM_RE = re.compile(r"(?P<hex>[0-9A-Fa-f]{64}) [ *]?(?P<name>[^\s*]\S*)")
_BSD_SUM_RE = re.compile(r"SHA256 \((?P<name>[^()\s]+)\) = (?P<hex>[0-9A-Fa-f]{64})")


def sums_records(text: str) -> list[tuple[str, str]]:
    """The (file name, sha256 in lower case) of each line of a checksum file that is whole in GNU's or BSD's form. Any
    other line is no record."""
    out = []
    for line in text.splitlines():
        m = _GNU_SUM_RE.fullmatch(line.rstrip()) or _BSD_SUM_RE.fullmatch(line.rstrip())
        if m is not None:
            out.append((m["name"], m["hex"].lower()))
    return out


def _vendor_record(sums: str | None, name: str, hosts: Collection[str]) -> str:
    """The sha256 that the vendor's checksum file at `sums` records for exactly the file `name`. Refused without a
    record, or when two of them disagree."""
    if sums is None:
        raise Refused(f"a vendor pin's installer names its checksum file (fetch_verified's fourth argument); the one "
                      f"for {name} names none")
    listed = {hexed for file, hexed in sums_records(fetch(sums, hosts).decode("utf-8", "replace")) if file == name}
    if len(listed) != 1:
        held = f"records of {name} that disagree ({', '.join(sorted(listed))})" if listed else f"no record of {name}"
        raise Refused(f"{sums} holds {held}")
    return listed.pop()


def _rewrite(repo: Path, spec: ToolSpec, pin: Pin, version: str, sha: str | None) -> None:
    """Replace the manifest by one with the pin moved, while no install runs. `sha` is a hashed pin's new sha256 or a
    commit pin's new commit. What follows the release or the commit in the entry's `version` stays."""
    if pin.shape == "commit":
        moved = {"version": f"{sha}{spec.version[len(pin.value):]}", "tag": f"{pin.prefix}{version}"}
    elif sha is not None:
        moved = {"version": f"{version}{spec.version[len(pin.value):]}", "sha256": sha}
    else:
        moved = {"version": re.sub(r"(==|@)\S+", rf"\g<1>{version}", pin.value)}
    path = repo / MANIFEST
    text = _manifest_text(path.read_text(encoding="utf-8"), spec, moved)
    with _locked(repo / INSTALL_LOCK, f"an install is running ({INSTALL_LOCK} is held)"):
        write_atomic(path, text, mode=stat.S_IMODE(os.lstat(path).st_mode), fsync=True)


def _manifest_text(text: str, spec: ToolSpec, moved: Mapping[str, str]) -> str:
    """The manifest `text` with the fields `moved` of `spec` changed, each on its one line `  <field>: "<value>"`."""
    lines = text.split("\n")
    start = next((i for i, ln in enumerate(lines) if ln == f"{spec.id}:"), len(lines))
    end = next((i for i in range(start + 1, len(lines)) if lines[i][:1] not in ("", " ")), len(lines))
    for name, new in moved.items():
        old = f'  {name}: "{getattr(spec, name)}"'
        hits = [i for i in range(start + 1, end) if lines[i] == old]
        if len(hits) != 1:
            raise Refused(f"{MANIFEST}: expected the entry `{spec.id}:` to hold the line `{old}` once")
        lines[hits[0]] = f'  {name}: "{new}"'
    return "\n".join(lines)
