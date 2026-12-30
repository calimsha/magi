"""What a tool's pin is and where its releases are read, from the manifest entry and from the text of its installer.
This is the one Python reader of `scripts/provision-tools.sh`."""
from __future__ import annotations

import re
import shlex
from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Literal

from ..provisioning import MANIFEST, PROVISION_SCRIPT, ToolSpec, Upstream
from .upstream import Source

# The provenance a hashed pin states → what vouches for its sha256 beside the download: the vendor's checksum file
# (`file`), a digest of the release listing (`sha256`, `sha512`) or nothing (None). A form of _NOTED may carry a note in
# parentheses. A bump refuses any other text.
PROVENANCES: Mapping[str, str | None] = MappingProxyType({
    "vendor": "file",
    "GitHub asset digest": "sha256",
    "rubygems index": "sha256",
    "recorded (the vendor's sha512 in releases.json matched when pinned)": "sha512",
    "recorded": None,
})
_NOTED = ("vendor", "GitHub asset digest", "rubygems index")
_NOTED_RE = re.compile(rf"(?P<form>{'|'.join(map(re.escape, _NOTED))}) \([^()]*\)")


class Refused(Exception):
    """A pin that cannot be read or moved, with the reason. A bump that raises it has written nothing."""


_INSTALL_RE = re.compile(r"^install_([a-z0-9_]+)\(\) \{", re.MULTILINE)
_TOP_RE = re.compile(r"^(?:[A-Za-z_][A-Za-z0-9_]*\(\) \{|# ----)", re.MULTILINE)
_REF_RE = re.compile(r"\$\{?(\w+)\}?")
_TAG_RE = re.compile(r"(?P<prefix>\D*)(?P<version>\d\S*)")
_COMMIT_RE = re.compile(r"[0-9a-f]{40}")
_SPEC_RE = re.compile(r"[A-Za-z0-9._-]+(?:==|@)(?P<version>\S+)")


def installers(script: str) -> dict[str, str]:
    """The text of each `install_<fn>` of `script`, by `<fn>`: the tool's id with `_` for `-`."""
    out = {}
    for m in _INSTALL_RE.finditer(script):
        end = _TOP_RE.search(script, m.end())
        out[m[1]] = script[m.start(): end.start() if end else len(script)]
    return out


@dataclass(frozen=True)
class Pin:
    """An entry's pin as a bump moves it."""
    shape: Literal["release", "commit", "spec"]     # spec: one or more packages, `name==version` or `name@version`
    value: str                                      # the part of the entry's `version` that moves
    version: str | None                             # its release; None: a commit without a tag, or several versions
    prefix: str = "v"                               # what a commit's tag has before the version

    @property
    def shown(self) -> str:
        """The pin as the report shows it."""
        return self.version or (f"commit {self.value[:7]}" if self.shape == "commit" else "-")


def read_pin(spec: ToolSpec) -> Pin:
    """The pin of `spec`. Refused when its `version` has none of the shapes of a Pin."""
    first = spec.version.partition(" ")[0]
    if spec.sha256 is not None:
        return Pin("release", first, first)
    if _COMMIT_RE.fullmatch(first):
        tag = _TAG_RE.fullmatch(spec.tag or "")
        return Pin("commit", first, tag["version"], tag["prefix"]) if tag else Pin("commit", first, None)
    packages = [_SPEC_RE.fullmatch(word) for word in spec.version.split()]
    versions = {m["version"] if m else None for m in packages}
    if None in versions:
        raise Refused(f"{MANIFEST}: {spec.id}'s version {spec.version[:80]!r} is no release number with a sha256, no "
                      "commit and no list of <name>==<version> (pip) or <name>@<version> (npm)")
    return Pin("spec", spec.version, versions.pop() if len(versions) == 1 else None)


def provenance(text: str) -> str | None:
    """The form of PROVENANCES that `text` states. None when it states none: it never counts as `recorded`."""
    if text in PROVENANCES:
        return text
    noted = _NOTED_RE.fullmatch(text)
    return noted["form"] if noted else None


@dataclass(frozen=True)
class Download:
    """What an installer downloads, as URLs with `{version}` where the script puts the version."""
    url: str
    sums: str | None    # the vendor's checksum file; None: the installer names none

    def at(self, version: str) -> tuple[str, str | None]:
        return (self.url.replace("{version}", version),
                self.sums.replace("{version}", version) if self.sums is not None else None)


def download(body: str) -> Download | None:
    """The one `fetch_verified` call in the installer's text `body`, None when it has none. Refused for a call of
    another shape, or for a URL that names a variable other than `$v`, the version, and `$base`."""
    lines = [ln.strip() for ln in re.sub(r"\\\n\s*", " ", body).splitlines()]
    calls = [_words(ln) for ln in lines if ln.startswith("fetch_verified ")]
    if not calls:
        return None
    local = {k: v for ln in lines if ln.startswith("local ") for k, _, v in (w.partition("=") for w in _words(ln)[1:])}
    words = calls[0]
    if len(calls) > 1 or len(words) not in (4, 5) or words[2] != "$sha":
        raise Refused(f"{PROVISION_SCRIPT}: expected one `fetch_verified URL \"$sha\" DEST [SUMS_URL]` in its installer")
    return Download(_template(words[1], local), _template(words[4], local) if len(words) == 5 else None)


def _words(line: str) -> list[str]:
    try:
        return shlex.split(line)
    except ValueError:
        raise Refused(f"{PROVISION_SCRIPT}: `{line}` does not read as shell words") from None


def _template(word: str, local: Mapping[str, str], depth: int = 0) -> str:
    def value(m: re.Match[str]) -> str:
        if m[1] == "v":
            return "{version}"
        if m[1] == "base" and "base" in local and depth == 0:
            return _template(local["base"], local, 1)
        raise Refused(f"{PROVISION_SCRIPT}: `{word}` names ${m[1]}, which is not the pin's version")
    return _REF_RE.sub(value, word)


def _upstream(spec: ToolSpec) -> Upstream:
    if isinstance(spec.upstream, Upstream):
        return spec.upstream
    if spec.upstream == "none":
        raise Refused(f"upstream: none in {MANIFEST}: no release line to follow, the pin moves by hand")
    raise Refused(f"no upstream in {MANIFEST}")


def source(spec: ToolSpec, pin: Pin, script: str) -> Source:
    """Where the releases of `spec` are read. Refused without an upstream, and for a GitHub release that the script does
    not download from that repository."""
    up = _upstream(spec)
    if up.kind != "github":
        return Source(up.kind, up.value)
    if pin.shape == "commit":
        return Source("github", up.value, pin.prefix)
    found = download(installers(script).get(spec.id.replace("-", "_"), ""))
    m = re.fullmatch(rf"https://github\.com/{re.escape(up.value)}/releases/download/(?P<prefix>[^/{{}}]*)"
                     r"\{version\}/[^/]+", found.url if found else "", re.IGNORECASE)
    if m is None:
        raise Refused(f"install_{spec.id.replace('-', '_')} downloads no release asset of github.com/{up.value}")
    return Source("github", up.value, m["prefix"])
