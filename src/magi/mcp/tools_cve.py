"""The cve helper's tools: advisory fetch, offline exploit search, PoC download and unpack into the quarantine
(docs/architecture/worker-tools.md, The PoC guards).

The role has no exec: what a tool runs on the pod is a fixed script here, and its inputs are validated first and reach
the script as positional arguments, never as shell text. Every destination is resolved on the pod before it is written
(`pocguard.CVE_GUARD`, `check_cve_destination`), so a link cannot lead a write out of the CVE's directory. The sha256
that counts is kept in the engagement directory (`engagement/pochashes.py`); the pod's `SHA256SUMS` is a copy no check
reads. A fetch follows no redirect: the result names the target, and a call with that URL is checked again."""
from __future__ import annotations

import json
import posixpath
import re
import shlex
from urllib.parse import urlsplit

from magi.addresses import host_of
from magi.engagement.pochashes import normal_cve, poc_hashes, record_hashes, relative
from magi.exec.fetchers import FetchError, nvd
from magi.exec.service import ExecError

from .datarefresh import EXPLOITDB, EXPLOITDB_CHECKOUT, refreshed
from .pocguard import CVE_GUARD, QUARANTINE, check_cve_destination, cve_refusal
from .refusal import ToolRefused
from .registry import Bodies

FETCH_CHARS = 60_000                 # an advisory page is clipped to this many bytes
FETCH_MAX_BYTES = 5_000_000          # the size of an advisory page, past which its fetch fails
FETCH_SECONDS = 60                   # the time one has
POC_MAX_BYTES = 20_000_000           # the size of one downloaded PoC file
UNPACK_MAX_MEMBERS = 5_000
UNPACK_MAX_BYTES = 200_000_000       # the uncompressed size of one archive
SEARCH_MAX_TERMS = 10
SEARCH_MAX_RESULTS = 40
SUMS_NAME = "SHA256SUMS"

_URL_LEN = 2_000
_TERM = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+:-]{0,39}")
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,99}")
_SHA = re.compile(r"[0-9a-f]{64}")
_ZIP_LINE = re.compile(r"(\S{7,10})\s+\S+\s+\S+\s+(\d+)\s+\S+\s+\S+\s+\S+\s+\S+\s+(.+)")
_ZIP_FRAME = re.compile(r"(Archive:|Zip file size:|\d+ files?, |Empty zipfile\.)")
_TAR_LINE = re.compile(r"([-dlhbcps])\S{9}\s+\S+\s+(\d+)\s+\S+\s+\S+\s+(.+)")
_TAR_EXT = (".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tbz2", ".tar.xz", ".txz")

# $1 the URL, $2 the characters shown, $3 the size cap, $4 the browser's name (its headers are the target's alone)
_FETCH = rf"""t=$(mktemp) || exit 125
curl -q -A "$4" -g -sS --proto =https --max-redirs 0 --max-time {FETCH_SECONDS} --max-filesize "$3" -o "$t" -w '%{{http_code}} %{{redirect_url}}' "$1"
rc=$?
echo
head -c "$2" "$t"
rm -f "$t"
exit $rc"""

_NO_SEARCHSPLOIT = 127
# prints the refresh stamp of the pod's Exploit-DB copy (`mcp.datarefresh`) on its first line, then searchsploit's JSON
_SEARCHSPLOIT = (f'command -v searchsploit >/dev/null 2>&1 || exit {_NO_SEARCHSPLOIT}\n'
                 f'{{ read -r stamp < {shlex.quote(EXPLOITDB.stamp)}; }} 2>/dev/null; printf "%s\\n" "$stamp"\n'
                 'exec searchsploit --json "$@"')

# $1 the CVE directory, $2 the file name, $3 the URL, $4 the size cap, $5 the browser's name
_DOWNLOAD = CVE_GUARD + r"""
cve_guard "$1" "$1/$2" || exit
mkdir -p "$1" || exit 125
f="$1/$2"
rm -f "$f"
out=$(curl -q -A "$5" -g -sS --proto =https --max-redirs 0 --max-time 180 --max-filesize "$4" -o "$f" -w '%{http_code} %{redirect_url}' "$3") || { rm -f "$f"; exit 22; }
case "$out" in "200 "*) ;; *) rm -f "$f"; echo "http $out" >&2; exit 22 ;; esac
sha256sum -- "$f"
wc -c < "$f"
"""

_TEST_FILE = r"""test -f "$1" && ! test -L "$1" || exit 3
test ! -e "$2" || exit 4"""

# $1 the archive, $2 the extraction directory, $3 the CVE directory. A link or special file under $2 after the
# extraction removes $2 (exit 6).
_UNPACK_HEAD = CVE_GUARD + r"""
cve_guard "$3" "$2" || exit
"""
_UNPACK_TAIL = r"""
if [ -n "$(find "$2" ! -type f ! -type d -print -quit)" ]; then rm -rf "$2"; exit 6; fi
cd "$2" && find . -type f -print0 | xargs -0 -r sha256sum"""

_UNZIP = _UNPACK_HEAD + r"""mkdir -p "$2" && unzip -q -n "$1" -d "$2" || { rm -rf "$2"; exit 5; }""" + _UNPACK_TAIL

_UNTAR = (_UNPACK_HEAD + r"""mkdir -p "$2" && tar -xf "$1" -C "$2" --no-same-owner --no-same-permissions || """
          r"""{ rm -rf "$2"; exit 5; }""" + _UNPACK_TAIL)


def _cve(cve_id: str) -> str:
    if (cve := normal_cve(cve_id.strip())) is None:
        raise ToolRefused(f"{cve_id!r} is not a CVE id (CVE-YYYY-NNNN, four or more digits)")
    return cve


def advisory_url(ctx, url: str, *, read: bool = False) -> tuple[str, str]:
    """(url, host) of a plain https URL on an advisory host in the session's scope check or, with `read`, on a read-only
    advisory host. ToolRefused for any other."""
    url = url.strip()
    if len(url) > _URL_LEN or not url.isascii() or not url.isprintable() or " " in url:
        raise ToolRefused("the URL must be one printable ASCII https URL of at most 2000 characters")
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        raise ToolRefused("the URL cannot be parsed") from None
    host = host_of(parts.netloc) or ""
    if parts.scheme != "https":
        raise ToolRefused("only https URLs are fetched")
    if not host or parts.username is not None or parts.password is not None or port not in (None, 443):
        raise ToolRefused("the URL must name a host, with no credentials and no port but 443")
    if ctx.scope_checked:
        # a read-only host is in no scope check: only what refuses a destination under every policy refuses it here
        if read and ctx.read_only_advisory(host) and ctx.scope.classify(host) != "excluded":
            ctx.check_destination(host, read_only=True)
            return url, host
        ctx.check_destination(host)
        if host not in ctx.scope.advisory:
            raise ToolRefused(f"{host} is not an advisory host (pods.advisory_hosts"
                              + (", or pods.advisory_read_hosts for advisory_fetch" if read else "")
                              + "): hand back its URL for the handler or the operator")
    else:
        raise ToolRefused("this engagement has no scope check to name the advisory hosts: nothing is fetched")
    return url, host


def search_terms(query: str) -> list[str]:
    """The words of `query` (`_TERM`): no shell metacharacter, no option."""
    terms = query.split()
    if not terms or len(terms) > SEARCH_MAX_TERMS:
        raise ToolRefused(f"the query is 1-{SEARCH_MAX_TERMS} words")
    if bad := next((t for t in terms if not _TERM.fullmatch(t)), None):
        raise ToolRefused(f"query word {bad[:40]!r} is refused: a word is letters, digits and . _ + : - only "
                          "(40 characters, starting with a letter or digit)")
    return terms


def _file_name(url: str, name: str) -> str:
    """`name`, or the URL path's last segment, as a plain file name."""
    name = name.strip() or posixpath.basename(urlsplit(url).path)
    if not _NAME.fullmatch(name) or name == SUMS_NAME:
        raise ToolRefused(f"the file name {name[:60]!r} is not a plain name ([A-Za-z0-9._-], at most 100 characters, "
                          "no leading dot): pass `name`")
    return name


def _member_error(name: str, kind: str) -> str | None:
    if kind not in "-d":
        return f"{name!r} is a link, device or special file"
    p = posixpath.normpath(name)
    if (not name or "\\" in name or "\0" in name or "\n" in name or p.startswith("/") or re.match(r"[A-Za-z]:", name)
            or ".." in p.split("/")):
        return f"{name!r} would land outside the directory"
    return None


def _check_listing(members: list[tuple[str, int, str]]) -> None:
    if len(members) > UNPACK_MAX_MEMBERS:
        raise ToolRefused(f"the archive has more than {UNPACK_MAX_MEMBERS} members")
    if sum(size for _k, size, _n in members) > UNPACK_MAX_BYTES:
        raise ToolRefused(f"the archive unpacks to more than {UNPACK_MAX_BYTES} bytes")
    for kind, _size, name in members:
        if why := _member_error(name, kind):
            raise ToolRefused(f"archive refused before extraction: {why}")


def zip_members(listing: str) -> list[tuple[str, int, str]]:
    """(type char, size, name) of each member in `unzip -Z` output; a line it does not understand is refused."""
    found = []
    for line in listing.splitlines():
        if not line.strip() or _ZIP_FRAME.match(line):
            continue
        if m := _ZIP_LINE.fullmatch(line):
            found.append((m.group(1)[0], int(m.group(2)), m.group(3)))
        else:
            raise ToolRefused("archive refused before extraction: its listing has a line this check cannot read")
    return found


def tar_members(listing: str) -> list[tuple[str, int, str]]:
    """(type char, size, name) of each member in `tar -tv` output; a line it does not understand is refused."""
    found = []
    for line in listing.splitlines():
        if not line.strip():
            continue
        if m := _TAR_LINE.fullmatch(line):
            found.append((m.group(1), int(m.group(2)), m.group(3)))
        else:
            raise ToolRefused("archive refused before extraction: its listing has a line this check cannot read")
    return found


def _hashed(out: str, prefix: str) -> dict[str, str]:
    """{`prefix` + path: hex} from sha256sum lines of paths written `./<path>`."""
    found: dict[str, str] = {}
    for line in out.splitlines():
        if (m := re.fullmatch(r"([0-9a-f]{64})  \./(.+)", line)) and (rel := relative(m.group(2))) is not None:
            found[prefix + rel] = m.group(1)
    return found


def _page(status: str, redirect: str, body: str) -> str:
    return f"[http {status}{redirect and f' redirect to {redirect}'}]\n{body}"


class CveTools(Bodies):
    def _sums(self, cve: str, new: dict[str, str]) -> None:
        if self.ctx.eng_dir is None:
            raise ToolRefused("no engagement directory to keep the PoC hashes in")
        record_hashes(self.ctx.eng_dir, cve, new)
        text = "".join(f"{d}  {p}\n" for p, d in sorted(poc_hashes(self.ctx.eng_dir, cve).items()))
        path = f"{QUARANTINE}/{cve}/{SUMS_NAME}"
        check_cve_destination(self.ex, path)
        self.ex.write_file(path, text, worker_id=self.ctx.worker_id)    # informational copy

    def advisory_fetch(self, url: str) -> str:
        """GET one https URL on an advisory host (NVD, CISA, cve.org, GitHub, GitLab, Exploit-DB, OSV) or a read-only
        vendor advisory host (MSRC, Red Hat, CVE Services, Fortinet, Palo Alto, Citrix, SonicWall, Cisco, Siemens,
        Schneider Electric); returns `[http <status>]` and the body, clipped. A redirect is not followed:
        the result names it, call again with that URL."""
        url, _host = advisory_url(self.ctx, url, read=True)
        try:
            answer = nvd(url, max_bytes=FETCH_MAX_BYTES, seconds=FETCH_SECONDS)
        except FetchError as e:
            raise ExecError(f"fetch failed: {e}") from None
        if answer is not None:
            status, redirect, page = answer
            return _page(str(status), redirect, page[:FETCH_CHARS].decode(errors="replace"))
        code, out, err = self.ex.sh(_FETCH, args=[url, str(FETCH_CHARS), str(FETCH_MAX_BYTES),
                                               self.ctx.pipeline_policy.scan.user_agent or ""])
        if code != 0:
            raise ExecError(f"fetch failed: {(err or out).strip()[-300:] or f'exit {code}'}")
        head, _, body = out.partition("\n")
        status, _, redirect = head.partition(" ")
        return _page(status, redirect.strip(), body)

    def exploit_search(self, query: str) -> str:
        """Offline `searchsploit` over the Exploit-DB copy in the pod: up to 10 words of letters, digits and . _ + : -
        (a product, a version, a CVE id). Returns title, EDB-ID, CVE codes, type, platform and date of each hit, and
        the date the copy was last refreshed."""
        terms = search_terms(query)
        code, out, err = self.ex.sh(self.ex.shell_env_prelude() + _SEARCHSPLOIT, args=terms)   # Exegol's PATH is .zshrc's
        if code == _NO_SEARCHSPLOIT:
            raise ToolRefused("this pod has no searchsploit, its image lacks it: say so in your hand-back, and meanwhile "
                              "look the product up on Exploit-DB with advisory_fetch")
        stamp, _, out = out.partition("\n")
        try:
            doc = json.loads(out)
            hits = doc.get("RESULTS_EXPLOIT", [])
        except (ValueError, AttributeError):
            raise ExecError(f"searchsploit gave no result (exit {code}): {(err or out).strip()[-300:]}") from None
        keep = ("Title", "EDB-ID", "Codes", "Type", "Platform", "Date_Published", "Verified")
        rows = [{k: h.get(k) for k in keep if k in h} for h in hits[:SEARCH_MAX_RESULTS]]
        more = f"\n[{len(hits) - SEARCH_MAX_RESULTS} more: narrow the query]" if len(hits) > SEARCH_MAX_RESULTS else ""
        day = refreshed(stamp) if doc.get("DB_PATH_EXPLOIT") == EXPLOITDB_CHECKOUT else None
        age = f"Exploit-DB copy refreshed {day}" if day else "Exploit-DB copy not refreshed since the image"
        return (json.dumps(rows, indent=1) if rows else "no result") + more + f"\n[{age}]"

    def poc_fetch(self, cve_id: str, url: str, name: str = "") -> str:
        """Download one file from an advisory host into loot/pocs/<CVE id>/<name> (`name`: a plain file name,
        default the URL's last path segment; give an extension an archive needs: repo.zip); never from a read-only
        vendor advisory host. Never followed through a redirect, at most 20 MB. Returns its path, size and
        sha256 (kept by the harness; the file is never run)."""
        cve = _cve(cve_id)
        url, _host = advisory_url(self.ctx, url)
        name = _file_name(url, name)
        if self.ctx.eng_dir is None:
            raise ToolRefused("no engagement directory to keep the PoC hashes in")
        dest = f"{QUARANTINE}/{cve}"
        code, out, err = self.ex.sh(_DOWNLOAD, args=[dest, name, url, str(POC_MAX_BYTES),
                                                  self.ctx.pipeline_policy.scan.user_agent or ""])
        if why := cve_refusal(code, dest, f"{dest}/{name}"):
            raise ToolRefused(why)
        if code != 0:
            raise ExecError(f"download failed: {(err or out).strip()[-300:] or f'exit {code}'}")
        lines = out.split()
        if len(lines) < 3 or not _SHA.fullmatch(lines[0]) or not lines[-1].isdigit():
            raise ExecError("download failed: the pod gave no hash")
        digest, size = lines[0], int(lines[-1])
        if size > POC_MAX_BYTES:
            self.ex.sh('rm -f -- "$1"', args=[f"{dest}/{name}"])
            raise ToolRefused(f"the file is {size} bytes: over the {POC_MAX_BYTES} limit, removed")
        self._sums(cve, {name: digest})
        return f"{dest}/{name}\nsize: {size}\nsha256: {digest}"

    def poc_unpack(self, cve_id: str, file: str) -> str:
        """Unpack a .zip or .tar(.gz/.bz2/.xz) of loot/pocs/<CVE id>/ into `<file>.unpacked/` beside it. The members
        are listed first: one that would land outside it (`..`, an absolute path), a link, a device, more than 5000
        members or more than 200 MB refuses the whole archive. Returns each unpacked file's sha256."""
        cve = _cve(cve_id)
        rel = relative(file.strip())
        if rel is None or not all(_NAME.fullmatch(seg) for seg in rel.split("/")):
            raise ToolRefused("file is a plain relative path inside the CVE's directory ([A-Za-z0-9._-] names)")
        zipped = rel.lower().endswith(".zip")
        if not zipped and not rel.lower().endswith(_TAR_EXT):
            raise ToolRefused("only .zip and .tar, .tar.gz, .tgz, .tar.bz2, .tar.xz archives are unpacked")
        if self.ctx.eng_dir is None:
            raise ToolRefused("no engagement directory to keep the PoC hashes in")
        cve_dir = f"{QUARANTINE}/{cve}"
        src, dest = f"{cve_dir}/{rel}", f"{cve_dir}/{rel}.unpacked"
        code, _out, _err = self.ex.sh(_TEST_FILE, args=[src, dest])
        if code == 3:
            raise ToolRefused(f"{rel} is not a file of {cve_dir}/")
        if code == 4:
            raise ToolRefused(f"{rel}.unpacked already exists")
        code, out, err = self.ex.sh('exec unzip -Z "$1"' if zipped else 'exec tar -tvf "$1"', args=[src])
        if code != 0:
            raise ExecError(f"cannot list {rel}: {(err or out).strip()[-300:] or f'exit {code}'}")
        _check_listing((zip_members if zipped else tar_members)(out))
        code, out, err = self.ex.sh(_UNZIP if zipped else _UNTAR, args=[src, dest, cve_dir])
        if why := cve_refusal(code, cve_dir, dest):
            raise ToolRefused(why)
        if code != 0:
            raise ExecError(f"unpack failed: {(err or out).strip()[-300:] or f'exit {code}'}"
                            + (" (a link or special file appeared: removed)" if code == 6 else ""))
        found = _hashed(out, f"{rel}.unpacked/")
        if found:
            self._sums(cve, found)
        return f"{dest}\n" + ("\n".join(f"{d}  {p}" for p, d in sorted(found.items())) or "(no files)")
