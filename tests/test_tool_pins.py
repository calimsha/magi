"""The tool manifest's pins against their upstreams (`pods/pins/`): the latest stable release of each kind of
upstream, the drift report, the bump of one pin and the `magi runtime tools` command, all through a fake upstream that
`Upstream` serves under the one fetch function: no request leaves the process."""
import fcntl
import gzip
import hashlib
import json
import os
import stat
import subprocess
import threading
from functools import partial
from typing import Any

import httpx
import pytest
from fixtures.ledger_seed import on_a_line
from fixtures.toolmanifest import TOOL_FILES, assert_agrees, tool_tree
from typer.testing import CliRunner

from magi.cli.main import app
from magi.pods import provisioning as PV
from magi.pods.pins import bump as PB
from magi.pods.pins import drift as PD
from magi.pods.pins import script as PS
from magi.pods.pins import upstream as UP

GH = "https://api.github.com/repos"
GRPCURL_DL = "https://github.com/fullstorydev/grpcurl/releases/download"
ASSETS = "https://release-assets.githubusercontent.com/github-production-release-asset"
ASSET = "grpcurl_1.10.0_linux_x86_64.tar.gz"
SUMS = f"{GRPCURL_DL}/v1.10.0/grpcurl_1.10.0_checksums.txt"
WEBSOCAT_ASSET = "websocat.x86_64-unknown-linux-musl"
WEBSOCAT = f"https://github.com/vi/websocat/releases/download/v1.15.0/{WEBSOCAT_ASSET}"
KUBELETCTL = "https://github.com/cyberark/kubeletctl/releases/download/v1.14/kubeletctl_linux_amd64"
DOTNET = "https://builds.dotnet.microsoft.com/dotnet/release-metadata/10.0/releases.json"
DOTNET_SDK = "https://builds.dotnet.microsoft.com/dotnet/Sdk/10.0.500/dotnet-sdk-10.0.500-linux-x64.tar.gz"
MIRROR = "https://mirror.openshift.com/pub/openshift-v4/clients/ocp/"
GCLOUD = "https://dl.google.com/dl/cloudsdk/channels/rapid/components-2.json"
LISTING_HOSTS = {"api.github.com", "pypi.org", "registry.npmjs.org", "rubygems.org", "dl.google.com",
                 "builds.dotnet.microsoft.com", "mirror.openshift.com"}


class Upstream:
    """Every upstream at once, as the transport under `upstream.fetch`: `answers` maps a URL to a body, a JSON
    value or a function making the `httpx.Response`; any other URL is a 404."""

    def __init__(self, answers: dict[str, Any]):
        self.answers: dict[str, Any] = answers
        self.requests: list[httpx.Request] = []

    @property
    def asked(self) -> list[str]:
        return [str(r.url) for r in self.requests]

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        answer = self.answers.get(str(request.url))
        if answer is None:
            return httpx.Response(404)
        if isinstance(answer, dict | list):
            answer = json.dumps(answer)
        if isinstance(answer, str):
            answer = answer.encode()
        if isinstance(answer, bytes):
            return httpx.Response(200, headers={"Content-Length": str(len(answer))}, stream=httpx.ByteStream(answer))
        made: httpx.Response = answer()
        return made


def serve(monkeypatch, answers: dict) -> Upstream:
    upstream = Upstream(answers)
    monkeypatch.setattr(UP, "TRANSPORT", httpx.MockTransport(upstream))
    return upstream


def moved(url: str):
    return lambda: httpx.Response(302, headers={"location": url})


def release(tag: str, *, prerelease=False, draft=False, assets=()) -> dict:
    """A GitHub release as the API lists it; `assets`: (name, its `digest` as GitHub publishes it, `sha256:<hex>`, or
    None)."""
    return {"tag_name": tag, "prerelease": prerelease, "draft": draft,
            "assets": [{"name": n, "digest": d} for n, d in assets]}


def grpcurl(version: str, data: bytes = b"grpcurl tarball", *, listed: str | None = None,
            prerelease: bool = False) -> dict:
    """What a bump of grpcurl to `version` reads: listing, release, download and the vendor checksum file, which lists
    `listed` (default: the download's sha256)."""
    asset = f"grpcurl_{version}_linux_x86_64.tar.gz"
    tagged = release(f"v{version}", prerelease=prerelease, assets=[(asset, None)])
    sums = f"{listed or hashlib.sha256(data).hexdigest()}  {asset}\n{'0' * 64}  grpcurl_{version}_osx_x86_64.tar.gz\n"
    return {f"{GH}/fullstorydev/grpcurl/releases?per_page=100": [
                release("v2.0.0", draft=True), release("v1.11.0-rc1", prerelease=True), tagged, release("v1.9.4")],
            f"{GH}/fullstorydev/grpcurl/releases/tags/v{version}": tagged,
            f"{GRPCURL_DL}/v{version}/{asset}": moved(f"{ASSETS}/{asset}"),
            f"{ASSETS}/{asset}": data,
            f"{GRPCURL_DL}/v{version}/grpcurl_{version}_checksums.txt": sums}


def websocat(digest: str | None, data: bytes = b"websocat 1.15.0") -> dict:
    """What a bump of websocat (a `GitHub asset digest` pin) to 1.15.0 reads; GitHub publishes `digest` for the asset."""
    return {f"{GH}/vi/websocat/releases?per_page=100": [release("v1.15.0", assets=[(WEBSOCAT_ASSET, digest)])],
            WEBSOCAT: data}


def kubeletctl(digest: str | None, data: bytes = b"kubeletctl 1.14") -> dict:
    """What a bump of kubeletctl (a `recorded` pin) to 1.14 reads; GitHub publishes `digest` for the asset."""
    return {f"{GH}/cyberark/kubeletctl/releases?per_page=100": [
                release("v1.14", assets=[("kubeletctl_linux_amd64", digest)])],
            KUBELETCTL: data}


def dotnet(files: list[dict], data: bytes = b"dotnet sdk") -> dict:
    """What a bump of toolchain-dotnet to 10.0.500 reads: the channel's releases.json, whose SDK entry lists `files`,
    and the download the script makes."""
    return {DOTNET: {"releases": [{"sdks": [{"version": "10.0.500", "files": files}]}]}, DOTNET_SDK: data}


def one_gadget(sha: str) -> dict:
    """What a bump of one_gadget (a `rubygems index` pin) to 2.2.0 reads: the gem's versions, 2.2.0's `sha` as given."""
    return {"https://rubygems.org/api/v1/versions/one_gadget.json": [
        {"number": "2.2.0", "prerelease": False, "platform": "ruby", "sha": sha},
        {"number": "2.1.1", "prerelease": False, "platform": "ruby", "sha": "d" * 64}]}


def ppmap_release(commit: str) -> dict:
    """What a bump of ppmap (a commit pin of a release's tag) to 1.3.0 reads: the listing and the ref of the tag, which
    names `commit`."""
    return {f"{GH}/kleiton0x00/ppmap/releases?per_page=100": [release("v1.3.0"), release("v1.2.0")],
            f"{GH}/kleiton0x00/ppmap/git/ref/tags/v1.3.0": {"object": {"type": "commit", "sha": commit}}}


def digests(root) -> dict:
    return {rel: hashlib.sha256((root / rel).read_bytes()).hexdigest() for rel in TOOL_FILES}


def checkout_files(root) -> dict:
    """The sha256 of every file under `root` but git's own, by its path relative to `root`."""
    return {p.relative_to(root): hashlib.sha256(p.read_bytes()).hexdigest() for p in root.rglob("*")
            if p.is_file() and ".git" not in p.relative_to(root).parts}


def entry(root, tool: str) -> PV.ToolSpec:
    return PV.manifest(root / PV.MANIFEST)[tool]


def edit_manifest(root, old: str, new: str) -> None:
    """The manifest of `root` with its one text `old` replaced by `new`."""
    path = root / PV.MANIFEST
    text = path.read_text()
    assert text.count(old) == 1, old
    path.write_text(text.replace(old, new))


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# ---------------------------------------------------------------- versions and listings

def test_versions_are_ordered_by_value_and_a_pre_release_is_no_stable_release():
    def key(version: str, pep440: bool = False) -> tuple:
        found = UP.version_key(version, pep440=pep440)
        assert found is not None, version
        return found
    assert key("1.10.0") > key("1.9.4") and key("1.13") == key("1.13.0") and key("2.0.0-rc1") < key("2.0.0")
    assert key("1.0.post1", pep440=True) > key("1.0", pep440=True) and UP.stable("1.0.post1", pep440=True)
    assert not any(UP.stable(v) for v in ("1.0.0-rc.1", "1.0.0rc1", "1.0.0.dev0", "4.23.0-ec.2", "1.0.post1", "v1.0"))
    assert UP.version_key("main") is None


@pytest.mark.parametrize("source, answers, latest, unstable", [
    (UP.Source("github", "github/codeql-action", "codeql-bundle-v"),
     {f"{GH}/github/codeql-action/releases?per_page=100": [
         release("codeql-bundle-v2.9.4"), release("codeql-bundle-v2.10.0"), release("v3.30.0"),
         release("codeql-bundle-v2.11.0", prerelease=True), release("codeql-bundle-v2.12.0", draft=True)]},
     "2.10.0", {"2.11.0", "2.12.0"}),
    (UP.Source("pypi", "bandit"),
     {"https://pypi.org/pypi/bandit/json": {"releases": {
         "1.9.4": [{"yanked": False}], "1.10.0": [{"yanked": True}, {"yanked": False}], "1.10.0.post1": [{}],
         "1.11.0rc1": [{}], "1.11.0.dev3": [{}], "1.12.0": [{"yanked": True}], "1.13.0": []}}},
     "1.10.0.post1", {"1.11.0rc1", "1.11.0.dev3", "1.12.0", "1.13.0"}),
    (UP.Source("npm", "promptfoo"),
     {"https://registry.npmjs.org/-/package/promptfoo/dist-tags": {"latest": "0.125.0", "next": "0.126.0-beta.1"}},
     "0.125.0", set()),
    (UP.Source("rubygems", "one_gadget"),
     {"https://rubygems.org/api/v1/versions/one_gadget.json": [
         {"number": "2.10.0", "prerelease": False, "platform": "ruby", "sha": "a" * 64},
         {"number": "2.9.4", "prerelease": False, "platform": "ruby", "sha": "b" * 64},
         {"number": "2.11.0.pre", "prerelease": True, "platform": "ruby"},
         {"number": "3.0.0", "prerelease": False, "platform": "java"}]},
     "2.10.0", {"2.11.0.pre"}),
    (UP.Source("gcloud", GCLOUD), {GCLOUD: {"version": "590.0.0", "revision": 20261110}}, "590.0.0", set()),
    (UP.Source("dotnet", DOTNET),
     {DOTNET: {"releases": [{"sdks": [{"version": "10.0.500-rc.1.26412.4"}]},
                            {"sdks": [{"version": "10.0.403"}, {"version": "10.0.310"}]},
                            {"sdk": {"version": "10.0.104"}}]}},
     "10.0.403", {"10.0.500-rc.1.26412.4"}),
    (UP.Source("openshift", MIRROR),
     {MIRROR: '<a href="4.9.4/">4.9.4/</a><a href="4.10.0/">4.10.0/</a><a href="4.11.0-rc.1/">x</a>'
              '<a href="4.11.0-ec.2/">x</a><a href="stable/">stable/</a><a href="latest-4.10/">x</a>'},
     "4.10.0", {"4.11.0-rc.1", "4.11.0-ec.2"}),
], ids=["github", "pypi", "npm", "rubygems", "gcloud", "dotnet", "openshift"])
def test_the_latest_stable_release_of_each_kind_of_upstream(monkeypatch, source, answers, latest, unstable):
    """The newest by value that is no pre-release, draft or wholly yanked release; npm's is `dist-tags.latest`."""
    upstream = serve(monkeypatch, answers)
    found = source.releases(partial(UP.fetch, hosts=(source.host,)))
    assert source.latest(found).version == latest
    assert {r.version for r in found if not r.stable} == unstable
    assert {u.split("/")[2] for u in upstream.asked} == {source.host}


def test_a_github_releases_latest_is_the_last_published_whatever_an_older_tag_is_worth_by_value(monkeypatch):
    """An old tag may outrank every later one by value; a listing that does not date every stable release is
    ordered by value."""
    def latest() -> str:
        found = src.latest(src.releases(partial(UP.fetch, hosts=(src.host,))))
        return found.version if found is not None else ""
    src, url = UP.Source("github", "inguardians/peirates"), f"{GH}/inguardians/peirates/releases?per_page=100"
    dated = [release("v1.1.35") | {"published_at": "2026-11-04T23:55:00Z"},
             release("v1.1.36-rc1", prerelease=True) | {"published_at": "2026-11-10T00:00:00Z"},
             release("v1.1.34") | {"published_at": "2026-10-14T20:47:04Z"},
             release("v1.14") | {"published_at": "2023-11-05T17:12:03Z"}]
    serve(monkeypatch, {url: dated})
    assert latest() == "1.1.35"
    serve(monkeypatch, {url: [*dated[:3], release("v1.14")]})
    assert latest() == "1.14"


@pytest.mark.parametrize("url, reason", [
    ("http://github.com/x", "not https"), ("https://evil.example/x", "evil.example is none of the hosts"),
    ("https://user@github.com/x", "is none of the hosts"), ("https://github.com:8443/x", "is none of the hosts")])
def test_fetch_reaches_only_an_https_url_on_a_host_it_is_given(monkeypatch, url, reason):
    upstream = serve(monkeypatch, {url: b"body"})
    with pytest.raises(UP.FetchError, match=reason):
        UP.fetch(url, ("github.com",))
    assert upstream.asked == []


def test_fetch_asks_for_an_uncompressed_answer_and_refuses_an_encoded_one_before_decoding_it(monkeypatch):
    """Every request asks for the identity encoding, and an answer encoded anyway is refused unread: a gzip body of a few
    KB that would decode past the listing cap is never decoded."""
    url = "https://pypi.org/pypi/garak/json"
    bomb = gzip.compress(b"\0" * (UP.LISTING_MAX + 1))
    upstream = serve(monkeypatch, {url: lambda: httpx.Response(200, content=bomb, headers={"Content-Encoding": "gzip"})})
    with pytest.raises(UP.FetchError, match="Content-Encoding gzip"):
        UP.fetch(url, ("pypi.org",))
    assert len(bomb) < 64 * 1024 and [r.headers["accept-encoding"] for r in upstream.requests] == ["identity"]


def no_github_token(monkeypatch) -> None:
    for var in UP.GITHUB_TOKEN_VARS:
        monkeypatch.delenv(var, raising=False)


@pytest.mark.parametrize("env, sent", [
    ({"GITHUB_TOKEN": "ghp_one"}, "Bearer ghp_one"), ({"GH_TOKEN": "gho_two"}, "Bearer gho_two"),
    ({"GITHUB_TOKEN": "ghp_one", "GH_TOKEN": "gho_two"}, "Bearer ghp_one"), ({}, None)],
    ids=["github-token", "gh-token", "both", "neither"])
def test_the_github_token_in_the_environment_goes_to_api_github_com_alone(tmp_path, monkeypatch, env, sent):
    """GITHUB_TOKEN, else GH_TOKEN; neither a download, its redirect, the checksum file nor a redirected listing
    carries it."""
    no_github_token(monkeypatch)
    for var, value in env.items():
        monkeypatch.setenv(var, value)
    root = tool_tree(tmp_path)
    moved_listing = "https://github.com/cyberark/kubeletctl/releases.json"
    upstream = serve(monkeypatch, {
        **grpcurl("1.10.0"), **kubeletctl(None),
        f"{GH}/cyberark/kubeletctl/releases?per_page=100": moved(moved_listing),
        moved_listing: [release("v1.14", assets=[("kubeletctl_linux_amd64", None)])]})
    PB.bump(root, "grpcurl")
    PB.bump(root, "kubeletctl")
    assert moved_listing in upstream.asked
    assert {(r.url.host, r.headers.get("authorization")) for r in upstream.requests} == {
        ("api.github.com", sent), ("github.com", None), ("release-assets.githubusercontent.com", None)}


def test_a_rate_limited_github_answer_is_reported_as_a_rate_limit_naming_the_variable_to_set(tmp_path, monkeypatch):
    """A 403 that says nothing of a rate limit stays an unreadable upstream, and nothing is written."""
    no_github_token(monkeypatch)
    root = tool_tree(tmp_path)
    before = digests(root)
    serve(monkeypatch, {
        f"{GH}/fullstorydev/grpcurl/releases?per_page=100": lambda: httpx.Response(
            403, headers={"x-ratelimit-remaining": "0", "x-ratelimit-reset": "1764806400"}),
        f"{GH}/aquasecurity/trivy/releases?per_page=100": lambda: httpx.Response(403)})
    rows = {d.id: d for d in PD.drift(root)}
    assert rows["grpcurl"].status == "unknown" and "until 00:00 UTC" in rows["grpcurl"].reason
    assert "set GITHUB_TOKEN" in rows["grpcurl"].reason and "unreachable" not in rows["grpcurl"].reason
    assert rows["trivy"].reason.startswith("upstream unreachable: ") and "TOKEN" not in rows["trivy"].reason
    serve(monkeypatch, {f"{GH}/fullstorydev/grpcurl/releases?per_page=100": lambda: httpx.Response(429)})
    with pytest.raises(UP.RateLimited, match="set GITHUB_TOKEN"):
        PB.bump(root, "grpcurl")
    monkeypatch.setenv("GH_TOKEN", "gho_two")
    with pytest.raises(UP.RateLimited, match="GH_TOKEN"):
        PB.bump(root, "grpcurl")
    assert digests(root) == before


def test_a_github_403_is_a_rate_limit_by_its_secondary_limit_message_and_waits_as_retry_after_says(monkeypatch):
    """The quota's reset time is named only when no request of it is left."""
    no_github_token(monkeypatch)
    url = f"{GH}/fullstorydev/grpcurl/releases?per_page=100"

    def answered(status: int, headers: dict | None = None, message: str = "") -> Exception:
        serve(monkeypatch, {url: lambda: httpx.Response(status, headers=headers, json={"message": message})})
        with pytest.raises(UP.FetchError) as refusal:
            UP.fetch(url, ("api.github.com",))
        return refusal.value

    secondary = answered(403, message="You have exceeded a secondary rate limit. Please wait a few minutes before "
                                      "you try again.")
    assert isinstance(secondary, UP.RateLimited) and "set GITHUB_TOKEN" in str(secondary)
    denied = answered(403, message="Resource not accessible by integration")
    assert not isinstance(denied, UP.RateLimited) and str(denied).endswith("HTTP 403")
    both = answered(403, {"retry-after": "60", "x-ratelimit-remaining": "12", "x-ratelimit-reset": "1764806400"})
    assert isinstance(both, UP.RateLimited) and "retry after 60 s" in str(both) and "until" not in str(both)
    spent = answered(429, {"x-ratelimit-remaining": "0", "x-ratelimit-reset": "1764806400"})
    assert "until 00:00 UTC" in str(spent)


@pytest.mark.parametrize("token", ["ghp_one\nX-Evil: 1", "ghp one", "ghp_\x01one", "ghp_ône"],
                         ids=["newline", "space", "control", "non-ascii"])
def test_a_malformed_github_token_stops_every_request_naming_its_variable_alone(monkeypatch, token):
    no_github_token(monkeypatch)
    monkeypatch.setenv("GITHUB_TOKEN", token)
    upstream = serve(monkeypatch, {})
    with pytest.raises(UP.FetchError) as refusal:
        UP.fetch(f"{GH}/fullstorydev/grpcurl/releases?per_page=100", ("api.github.com",))
    assert "GITHUB_TOKEN" in str(refusal.value) and "one" not in str(refusal.value)
    assert upstream.asked == []


def test_a_transport_error_of_a_request_carrying_the_github_token_says_nothing_of_it(monkeypatch):
    """A transport error of a request that carried the token raises a FetchError whose text, cause and context hold
    nothing of the error, which may quote the header; one of a request without the token keeps the error's text."""
    no_github_token(monkeypatch)
    url = f"{GH}/fullstorydev/grpcurl/releases?per_page=100"

    def failing(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError(f"refused {request.headers.get('authorization')}", request=request)
    monkeypatch.setattr(UP, "TRANSPORT", httpx.MockTransport(failing))
    with pytest.raises(UP.FetchError) as plain:
        UP.fetch(url, ("api.github.com",))
    assert str(plain.value) == f"{url}: refused None"
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_secret")
    with pytest.raises(UP.FetchError) as carried:
        UP.fetch(url, ("api.github.com",))
    assert str(carried.value) == f"{url}: ConnectError"
    assert carried.value.__cause__ is None and carried.value.__context__ is None


# ---------------------------------------------------------------- the report

def test_the_report_says_behind_current_or_unknown_with_the_reason_and_writes_nothing(tmp_path, monkeypatch):
    """An apt entry has no line, and every request goes to a listing host."""
    root = tool_tree(tmp_path)
    before = digests(root)
    upstream = serve(monkeypatch, {
        f"{GH}/fullstorydev/grpcurl/releases?per_page=100": [
            release("v1.9.4"), release("v1.10.0"), release("v2.0.0-rc1", prerelease=True)],
        "https://pypi.org/pypi/bandit/json": {"releases": {"1.9.4": [{}], "1.9.3": [{}], "1.10.0b1": [{}]}},
        "https://pypi.org/pypi/garak/json": lambda: httpx.Response(503),
        f"{GH}/aquasecurity/trivy/releases?per_page=100": [
            release("v0.76.0-rc1", prerelease=True), release("v0.77.0", draft=True)]})
    rows = {d.id: d for d in PD.drift(root)}
    assert list(rows) == [t for t, s in PV.manifest(root / PV.MANIFEST).items() if s.method != "apt"]
    assert "toolchain-dotnet" in rows and "toolchain-c" not in rows and "apt-packages" not in rows
    assert (rows["grpcurl"].pinned, rows["grpcurl"].latest, rows["grpcurl"].status) == ("1.9.4", "1.10.0", "behind")
    assert (rows["bandit"].latest, rows["bandit"].status) == ("1.9.4", "current")
    assert rows["garak"].status == "unknown" and rows["garak"].reason.startswith("upstream unreachable: ")
    assert "HTTP 503" in rows["garak"].reason
    assert (rows["trivy"].status, rows["trivy"].reason) == ("unknown", "no stable release")
    for none in ("cloud-libs", "nord-stream"):
        assert rows[none].status == "unknown" and rows[none].reason.startswith("upstream: none"), none
    assert rows["nord-stream"].pinned == "commit d10336f" and rows["skillspector"].pinned == "2.12.0"
    assert digests(root) == before
    assert upstream.asked and {u.split("/")[2] for u in upstream.asked} <= LISTING_HOSTS


# ---------------------------------------------------------------- the bump: what vouches for a hash

def test_a_vendor_pin_moves_with_the_hash_of_its_download_in_its_entry(tmp_path, monkeypatch):
    """The download follows GitHub's redirect to its asset host, and nothing else of the manifest moves."""
    root = tool_tree(tmp_path)
    data = b"grpcurl 1.10.0 tarball"
    old, before = entry(root, "grpcurl"), (root / PV.MANIFEST).read_text()
    upstream = serve(monkeypatch, grpcurl("1.10.0", data))
    done = PB.bump(root, "grpcurl")
    assert (done.old, done.new, done.files) == ("1.9.4", "1.10.0", TOOL_FILES) and done.hashed is not None
    assert (done.hashed.sha256, done.hashed.url, done.hashed.size) == (sha256(data), f"{GRPCURL_DL}/v1.10.0/{ASSET}",
                                                                       len(data))
    assert SUMS in done.hashed.vouched[0]                                  # what vouches: the vendor's checksum file
    assert entry(root, "grpcurl") == old.model_copy(update={"version": "1.10.0", "sha256": sha256(data)})
    assert (old.version, old.provenance) == ("1.9.4", "vendor") and old.sha256 is not None
    assert (root / PV.MANIFEST).read_text() == before.replace('"1.9.4"\n  sha256', '"1.10.0"\n  sha256').replace(
        old.sha256, sha256(data))
    assert_agrees(root)
    assert {u.split("/")[2] for u in upstream.asked} == {"api.github.com", "github.com",
                                                          "release-assets.githubusercontent.com"}
    assert {r.headers["accept-encoding"] for r in upstream.requests} == {"identity"}


@pytest.mark.parametrize("sums, refused", [
    ("{sha}  {asset}\n", None),
    ("{sha} *{asset}\n", None),
    ("SHA256 ({asset}) = {sha}\n", None),
    ("{upper}  {asset}\r\n", None),
    ("{sha}f  {asset}\n", "holds no record of"),
    ("{sha}  {asset}.evil\n", "holds no record of"),
    ("# {sha}  {asset}\n", "holds no record of"),
    ("{sha}  {asset}\n{other}  {asset}\n", "holds records of .* that disagree"),
    ("{other}  {asset}\n{sha}  grpcurl_1.10.0_osx_x86_64.tar.gz\n", f"says {'1' * 64}"),
], ids=["gnu", "gnu-binary", "bsd", "upper-crlf", "65-hex", "another-name", "comment", "records-disagree",
        "hash-of-another-file"])
def test_a_vendor_checksum_file_vouches_only_by_an_exact_record_of_the_downloaded_file(tmp_path, monkeypatch, sums,
                                                                                    refused):
    """A record is GNU text or binary, or BSD, with exactly the download's name; without one, or with records that
    disagree, the file is not downloaded."""
    root = tool_tree(tmp_path)
    data = b"grpcurl 1.10.0"
    answers = grpcurl("1.10.0", data)
    answers[SUMS] = sums.format(sha=sha256(data), upper=sha256(data).upper(), asset=ASSET, other="1" * 64)
    upstream = serve(monkeypatch, answers)
    before = digests(root)
    if refused is None:
        done = PB.bump(root, "grpcurl")
        assert done.hashed == PB.Hashed(sha256(data), f"{GRPCURL_DL}/v1.10.0/{ASSET}", len(data),
                                       (f"checked against the vendor's checksum file at {SUMS}",))
        assert_agrees(root)
        return
    with pytest.raises(PS.Refused, match=refused):
        PB.bump(root, "grpcurl")
    assert digests(root) == before
    assert (f"{GRPCURL_DL}/v1.10.0/{ASSET}" in upstream.asked) == refused.startswith("says")


@pytest.mark.parametrize("tool, answers, missing", [
    ("toolchain-dotnet", dotnet([]), "sha512 for dotnet-sdk-10.0.500-linux-x64.tar.gz"),
    ("toolchain-dotnet", dotnet([{"url": DOTNET_SDK, "rid": "linux-x64"}]), "sha512 for dotnet-sdk-10.0.500-linux-x64"),
    ("toolchain-dotnet", dotnet([{"url": DOTNET_SDK.replace("linux-x64", "linux-arm64"),
                                  "hash": hashlib.sha512(b"dotnet sdk").hexdigest()}]), "sha512 for dotnet-sdk-10.0.500"),
    ("websocat", websocat(None), f"sha256 for {WEBSOCAT_ASSET}"),
], ids=["dotnet-no-files", "dotnet-no-hash", "dotnet-another-file", "github-no-digest"])
def test_a_pin_whose_provenance_names_a_vendor_digest_is_refused_before_any_download_when_the_listing_lacks_it(
        tmp_path, monkeypatch, tool, answers, missing):
    """The digest is .NET's sha512 in releases.json or GitHub's asset digest, listed for that very file."""
    root = tool_tree(tmp_path)
    before = digests(root)
    upstream = serve(monkeypatch, answers)
    with pytest.raises(PS.Refused, match=f"publishes no {missing}"):
        PB.bump(root, tool)
    assert digests(root) == before and DOTNET_SDK not in upstream.asked and WEBSOCAT not in upstream.asked


@pytest.mark.parametrize("tool, answers, malformed", [
    ("kubeletctl", kubeletctl("sha256:" + "d" * 63), "sha256 for kubeletctl_linux_amd64: 'sha256:d"),
    ("kubeletctl", kubeletctl("sha256:" + "d" * 65), "sha256 for kubeletctl_linux_amd64: 'sha256:d"),
    ("kubeletctl", kubeletctl("sha256:" + "d" * 64 + "\n"), r"sha256 for kubeletctl_linux_amd64: 'sha256:d{64}\\n'"),
    ("websocat", websocat("sha256:" + "e" * 63), f"sha256 for {WEBSOCAT_ASSET}"),
    ("toolchain-dotnet", dotnet([{"url": DOTNET_SDK, "hash": hashlib.sha512(b"dotnet sdk").hexdigest()[:-1]}]),
     "sha512 for dotnet-sdk-10.0.500-linux-x64.tar.gz"),
    ("one_gadget", one_gadget("c" * 63), "sha256 for one_gadget-2.2.0.gem"),
], ids=["recorded-63-hex", "recorded-65-hex", "recorded-trailing-newline", "asset-digest-63-hex", "dotnet-127-hex",
        "rubygems-63-hex"])
def test_a_digest_a_listing_publishes_malformed_refuses_the_bump_whatever_the_provenance(tmp_path, monkeypatch, tool,
                                                                                      answers, malformed):
    """A malformed digest is not an absent one: a `recorded` pin refuses it too."""
    root = tool_tree(tmp_path)
    before = digests(root)
    upstream = serve(monkeypatch, answers)
    with pytest.raises(PS.Refused, match=f"publishes a malformed {malformed}"):
        PB.bump(root, tool)
    assert digests(root) == before and not {KUBELETCTL, WEBSOCAT, DOTNET_SDK} & set(upstream.asked)


@pytest.mark.parametrize("stated", [
    "recorded (the vendor's SHA512 in releases.json matched when pinned)",
    "recorded (vendor's sha512 in releases.json matched when pinned)",
    "recorded (the vendor\u2019s sha512 in releases.json matched when pinned)",
    "recorded (checked by hand)",
], ids=["SHA512", "without-the", "typographic-apostrophe", "recorded-with-a-note"])
def test_a_hashed_pin_that_states_no_known_provenance_is_refused_never_taken_as_recorded(tmp_path, monkeypatch, stated):
    """A provenance is matched whole, so a reworded one refuses the bump before any download."""
    root = tool_tree(tmp_path)
    edit_manifest(root, f'provenance: "{entry(root, "toolchain-dotnet").provenance}"', f'provenance: "{stated}"')
    before = digests(root)
    upstream = serve(monkeypatch, dotnet([]))
    with pytest.raises(PS.Refused) as refusal:
        PB.bump(root, "toolchain-dotnet")
    assert all(x in str(refusal.value) for x in ("content/tools.yaml: ", "toolchain-dotnet", f"`{stated}`"))
    assert ("`vendor`, `GitHub asset digest`, `rubygems index` (alone or with a note in parentheses), or exactly "
            "`recorded (the vendor's sha512 in releases.json matched when pinned)` or `recorded`") in str(refusal.value)
    assert digests(root) == before and DOTNET_SDK not in upstream.asked


def test_a_dotnet_pin_moves_only_with_the_vendors_sha512_of_its_download(tmp_path, monkeypatch):
    """The .NET SDK's pin moves with the sha256 of its download once the sha512 releases.json publishes for that file
    is the download's (its case aside); another sha512 refuses it, and its provenance stays."""
    root = tool_tree(tmp_path)
    data = b"dotnet sdk"
    before = digests(root)
    serve(monkeypatch, dotnet([{"url": DOTNET_SDK, "hash": hashlib.sha512(b"another").hexdigest()}], data))
    with pytest.raises(PS.Refused, match="its sha512 is .*, and the vendor's sha512 in releases.json for "
                                        "dotnet-sdk-10.0.500-linux-x64.tar.gz says"):
        PB.bump(root, "toolchain-dotnet")
    assert digests(root) == before
    serve(monkeypatch, dotnet([{"url": DOTNET_SDK, "hash": hashlib.sha512(data).hexdigest().upper()}], data))
    done = PB.bump(root, "toolchain-dotnet")
    assert done.hashed == PB.Hashed(sha256(data), DOTNET_SDK, len(data), (
        "checked against the vendor's sha512 in releases.json for dotnet-sdk-10.0.500-linux-x64.tar.gz",))
    moved_to = entry(root, "toolchain-dotnet")
    assert (moved_to.version, moved_to.sha256) == ("10.0.500", sha256(data))
    assert moved_to.provenance == "recorded (the vendor's sha512 in releases.json matched when pinned)"
    assert_agrees(root)


def test_a_recorded_pin_is_vouched_for_by_its_download_alone_and_a_digest_github_lists_must_match_it(tmp_path,
                                                                                                   monkeypatch):
    root = tool_tree(tmp_path)
    data = b"kubeletctl 1.14"
    before = digests(root)
    serve(monkeypatch, kubeletctl("sha256:" + "d" * 64, data))
    with pytest.raises(PS.Refused, match=f"its sha256 is {sha256(data)}, and the sha256 GitHub lists for "
                                        f"kubeletctl_linux_amd64 says {'d' * 64}"):
        PB.bump(root, "kubeletctl")
    assert digests(root) == before
    serve(monkeypatch, kubeletctl(None, data))
    done = PB.bump(root, "kubeletctl")
    assert done.hashed == PB.Hashed(sha256(data), KUBELETCTL, len(data),
                                   ("recorded from this download: nothing but the download vouches for it",))
    moved_to = entry(root, "kubeletctl")
    assert (moved_to.version, moved_to.sha256, moved_to.provenance) == ("1.14", sha256(data), "recorded")
    assert_agrees(root)


def test_a_github_asset_digest_pin_moves_with_the_digest_github_lists_and_never_another(tmp_path, monkeypatch):
    root = tool_tree(tmp_path)
    data = b"websocat 1.15.0"
    before = digests(root)
    serve(monkeypatch, websocat("sha256:" + "e" * 64, data))
    with pytest.raises(PS.Refused, match=f"and the sha256 GitHub lists for {WEBSOCAT_ASSET} says {'e' * 64}"):
        PB.bump(root, "websocat")
    assert digests(root) == before
    serve(monkeypatch, websocat(f"sha256:{sha256(data)}", data))
    done = PB.bump(root, "websocat")
    assert done.hashed == PB.Hashed(sha256(data), WEBSOCAT, len(data),
                                   (f"checked against the sha256 GitHub lists for {WEBSOCAT_ASSET}",))
    moved_to = entry(root, "websocat")
    assert (moved_to.version, moved_to.sha256, moved_to.provenance) == ("1.15.0", sha256(data), "GitHub asset digest")
    assert_agrees(root)


def test_a_gem_pin_takes_the_sha256_of_the_rubygems_index(tmp_path, monkeypatch):
    root = tool_tree(tmp_path)
    upstream = serve(monkeypatch, one_gadget("c" * 64))
    done = PB.bump(root, "one_gadget")
    assert done.new == "2.2.0" and done.hashed is not None and "one_gadget-2.2.0.gem" in done.hashed.vouched[0]
    assert (done.hashed.sha256, done.hashed.url, done.hashed.size) == ("c" * 64, None, None)     # no download
    moved_to = entry(root, "one_gadget")
    assert (moved_to.version, moved_to.sha256, moved_to.provenance) == ("2.2.0", "c" * 64, "rubygems index")
    assert_agrees(root)
    assert {u.split("/")[2] for u in upstream.asked} == {"rubygems.org"}


@pytest.mark.parametrize("change, refused", [
    ("moved to a host outside the entry's", "evil.example is none of the hosts this request may reach"),
    ("moved to http", "not https"),
    ("answered gzip", "answered with Content-Encoding gzip"),
    ("declared over the cap", "17 bytes, more than the 16 it may have"),
    ("streamed over the cap", "more than the 16 bytes it may have")])
def test_a_bump_downloads_only_over_https_from_the_entrys_hosts_uncompressed_and_within_its_size_cap(
        tmp_path, monkeypatch, change, refused):
    root = tool_tree(tmp_path)
    answers = grpcurl("1.10.0", b"x" * 17)
    if change.startswith("moved"):
        target = "https://evil.example/a" if "outside" in change else f"{ASSETS.replace('https:', 'http:')}/{ASSET}"
        answers[f"{GRPCURL_DL}/v1.10.0/{ASSET}"] = moved(target)
    elif change == "answered gzip":
        answers[f"{ASSETS}/{ASSET}"] = lambda: httpx.Response(200, content=gzip.compress(b"x" * 17),
                                                              headers={"Content-Encoding": "gzip"})
    else:
        monkeypatch.setattr(PB, "ARTIFACT_MAX", 16)
        if change.startswith("streamed"):
            answers[f"{ASSETS}/{ASSET}"] = lambda: httpx.Response(200, content=iter([b"x" * 9, b"x" * 8]))
    before = digests(root)
    serve(monkeypatch, answers)
    with pytest.raises(UP.FetchError, match=refused):
        PB.bump(root, "grpcurl")
    assert digests(root) == before


# ---------------------------------------------------------------- the bump: versions and refusals

def test_a_pip_an_npm_and_a_venv_pin_move_their_version_alone(tmp_path, monkeypatch):
    """A pip pin moves to PyPI's latest final release (a yanked release and a candidate above it pass), an npm pin to
    npm's `dist-tags.latest`, a venv pinned at one version with every library of it: the entry's version alone."""
    root = tool_tree(tmp_path)
    serve(monkeypatch, {
        "https://pypi.org/pypi/garak/json": {"releases": {
            "0.17.0": [{}], "0.18.0": [{"yanked": False}], "0.18.1": [{"yanked": True}], "0.19.0rc1": [{}]}},
        "https://registry.npmjs.org/-/package/promptfoo/dist-tags": {"latest": "0.125.0", "next": "0.126.0-beta.1"},
        "https://pypi.org/pypi/grpcio/json": {"releases": {"1.84.0": [{}], "1.85.0": [{}], "1.86.0rc1": [{}]}}})
    bumped = [PB.bump(root, tool) for tool in ("garak", "promptfoo", "grpc-python")]
    assert [(b.new, b.hashed, b.unhashed) for b in bumped] == [
        ("0.18.0", None, "pip"), ("0.125.0", None, "npm"), ("1.85.0", None, "venv")]
    assert [entry(root, tool).version for tool in ("garak", "promptfoo", "grpc-python")] == [
        "garak==0.18.0", "promptfoo@0.125.0", "grpcio==1.85.0 grpcio-tools==1.85.0 grpcio-reflection==1.85.0"]
    assert_agrees(root)


def test_a_commit_pin_of_a_tag_moves_to_the_commit_of_the_latest_stable_releases_tag(tmp_path, monkeypatch):
    """An annotated tag is followed to its commit and nothing is downloaded; a commit pin of no tag is refused."""
    root = tool_tree(tmp_path)
    monkeypatch.setattr("magi.config.paths.repo_root", lambda: root)
    commit, tag_object, ppmap = (hashlib.sha1(s).hexdigest() for s in (b"skillspector", b"tag", b"ppmap"))
    upstream = serve(monkeypatch, {
        f"{GH}/NVIDIA/SkillSpector/releases?per_page=100": [
            release("v2.14.0-rc1", prerelease=True), release("v2.13.9"), release("v2.12.0")],
        f"{GH}/NVIDIA/SkillSpector/git/ref/tags/v2.13.9": {"object": {"type": "tag", "sha": tag_object}},
        f"{GH}/NVIDIA/SkillSpector/git/tags/{tag_object}": {"object": {"type": "commit", "sha": commit}},
        **ppmap_release(ppmap)})
    whole = (root / PV.MANIFEST).read_text()
    edit_manifest(root, '  tag: "v2.12.0"\n', "")
    before = digests(root)
    with pytest.raises(PS.Refused, match=r"skillspector .*c7958a3"):
        PB.bump(root, "skillspector")
    assert digests(root) == before and upstream.asked == []
    (root / PV.MANIFEST).write_text(whole)
    done = PB.bump(root, "skillspector")
    assert (done.old, done.new, done.commit, done.tag, done.hashed, done.files) == (
        "2.12.0", "2.13.9", commit, "v2.13.9", None, TOOL_FILES)
    res = CliRunner().invoke(app, ["runtime", "tools", "--bump", "ppmap"])
    assert res.exit_code == 0 and on_a_line(res.stdout, "ppmap", "1.2.0", "1.3.0") and on_a_line(res.stdout, ppmap,
                                                                                                "v1.3.0")
    assert [(s.version, s.tag) for s in (entry(root, "skillspector"), entry(root, "ppmap"))] == [
        (f"{commit} py=/root/.pyenv/versions/3.13.15/bin/python3", "v2.13.9"), (f"{ppmap} chromedp=v0.14.1", "v1.3.0")]
    assert_agrees(root)
    assert {u.split("/")[2] for u in upstream.asked} == {"api.github.com"}


def test_a_commit_pin_stands_while_its_tag_names_its_commit_and_moves_when_the_tag_names_another(tmp_path,
                                                                                                  monkeypatch):
    """A commit pin at the latest stable release stands, writing nothing, only while the tag's ref names its commit;
    once the tag names another commit the pin moves to it, its tag kept."""
    root = tool_tree(tmp_path)
    monkeypatch.setattr("magi.config.paths.repo_root", lambda: root)
    pinned, moved_to = "c7958a3268d9498644b22edb75d0f051bbc8cbfc", hashlib.sha1(b"retagged").hexdigest()
    ref = f"{GH}/NVIDIA/SkillSpector/git/ref/tags/v2.12.0"
    upstream = serve(monkeypatch, {f"{GH}/NVIDIA/SkillSpector/releases?per_page=100": [release("v2.12.0")],
                                   ref: {"object": {"type": "commit", "sha": pinned}}})
    before = digests(root)
    assert PB.bump(root, "skillspector").files == () and digests(root) == before
    upstream.answers[ref] = {"object": {"type": "commit", "sha": moved_to}}
    res = CliRunner().invoke(app, ["runtime", "tools", "--bump", "skillspector"])
    assert res.exit_code == 0 and on_a_line(res.stdout, "skillspector", "2.12.0") and on_a_line(res.stdout, moved_to,
                                                                                                 "v2.12.0")
    now = entry(root, "skillspector")
    assert now.version.startswith(f"{moved_to} py=") and now.tag == "v2.12.0"
    assert_agrees(root)


def test_to_takes_an_older_release_and_a_pre_release_only_with_force(tmp_path, monkeypatch):
    """`--to` pins the release named, an older one included; a pre-release is refused, writing nothing, until forced."""
    root = tool_tree(tmp_path)
    serve(monkeypatch, {**grpcurl("1.9.3", b"older"), **grpcurl("1.11.0-rc1", b"candidate", prerelease=True)})
    done = PB.bump(root, "grpcurl", "1.9.3")
    assert (done.old, done.new, done.hashed and done.hashed.sha256) == ("1.9.4", "1.9.3", sha256(b"older"))
    assert_agrees(root)
    before = digests(root)
    with pytest.raises(PS.Refused, match=r"1\.11\.0-rc1.*--force"):
        PB.bump(root, "grpcurl", "v1.11.0-rc1")
    assert digests(root) == before
    done = PB.bump(root, "grpcurl", "1.11.0-rc1", force=True)
    assert (done.new, done.prerelease) == ("1.11.0-rc1", True)
    assert_agrees(root)


@pytest.mark.parametrize("tool, error, reason", [
    ("nothing", PB.UnknownTool, "'nothing' is no entry of content/tools.yaml"),
    ("toolchain-c", PS.Refused, "toolchain-c is an apt entry: Debian's packages, with no pin to move"),
    ("cloud-libs", PS.Refused, "upstream: none"),
    ("nord-stream", PS.Refused, "upstream: none")])
def test_a_bump_refuses_an_id_no_entry_has_an_apt_entry_an_upstream_none_entry_and_a_commit_pin(
        tmp_path, monkeypatch, tool, error, reason):
    root = tool_tree(tmp_path)
    before = digests(root)
    upstream = serve(monkeypatch, {})
    with pytest.raises(error, match=reason):
        PB.bump(root, tool)
    assert digests(root) == before and upstream.asked == []


def test_a_release_whose_entry_holds_no_digest_is_refused_before_any_request(tmp_path, monkeypatch):
    root = tool_tree(tmp_path)
    edit_manifest(root, f'  sha256: "{entry(root, "grpcurl").sha256}"\n  provenance: "vendor"\n', "")
    before = digests(root)
    upstream = serve(monkeypatch, grpcurl("1.10.0"))
    with pytest.raises(PS.Refused, match=r"content/tools\.yaml: grpcurl.*'1\.9\.4'"):
        PB.bump(root, "grpcurl")
    assert digests(root) == before and upstream.asked == []


def test_the_script_stops_naming_a_registered_tool_the_manifest_gives_no_pin(tmp_path):
    """The script plans and installs nothing while an id of its registry has no `version` line in the manifest beside
    it, and none when that manifest is missing."""
    root = tool_tree(tmp_path)

    def dry_run() -> tuple[int, str, str]:
        r = subprocess.run(["bash", str(root / PV.PROVISION_SCRIPT), "--only", "grpcurl", "--my-resources", str(tmp_path)],
                           capture_output=True, text=True, timeout=60, check=False)
        return r.returncode, r.stdout, r.stderr
    assert dry_run()[0] == 0
    edit_manifest(root, '  version: "garak==0.17.0"\n', "")
    code, out, err = dry_run()
    assert (code, out) == (2, "") and on_a_line(err, "content/tools.yaml", "garak", "no pin")
    (root / PV.MANIFEST).unlink()
    code, out, err = dry_run()
    assert (code, out) == (2, "") and "content/tools.yaml" in err


def test_a_version_that_is_no_version_token_is_never_written(tmp_path, monkeypatch):
    """What a bump writes, and the script the host agent runs then reads, is a version token: a `--to` of shell text is
    refused before any request, and so is a listed version longer than a version token."""
    root = tool_tree(tmp_path)
    before = digests(root)
    upstream = serve(monkeypatch, {f"{GH}/fullstorydev/grpcurl/releases?per_page=100": [release("v1." + "1." * 40 + "0")]})
    for to in ("1.0;id", "1.10.0$(id)", "1.0\nX=1"):
        with pytest.raises(PS.Refused, match="is no version"):
            PB.bump(root, "grpcurl", to, force=True)
    assert upstream.asked == []
    with pytest.raises(PS.Refused, match="version"):
        PB.bump(root, "grpcurl")
    assert digests(root) == before


# ---------------------------------------------------------------- the bump: its write

@pytest.mark.parametrize("call", ["fsync", "replace"])
def test_a_bump_that_fails_before_its_rename_leaves_the_manifest_as_it_was(tmp_path, monkeypatch, call):
    """A bump whose write or rename fails says nothing was written: the manifest was whole at its old pin until then and
    is byte for byte as it was, and the checkout gains no file but the two locks."""
    root = tool_tree(tmp_path)
    monkeypatch.setattr("magi.config.paths.repo_root", lambda: root)
    before = checkout_files(root)
    serve(monkeypatch, grpcurl("1.10.0"))
    read = []

    def failing(*args):
        read.append(checkout_files(root)[PV.MANIFEST])
        raise OSError("no space left on device")
    monkeypatch.setattr(os, call, failing)
    res = CliRunner().invoke(app, ["runtime", "tools", "--bump", "grpcurl"])
    assert res.exit_code == 1 and on_a_line(res.stderr, "nothing written", "no space left on device")
    assert read == [before[PV.MANIFEST]]
    assert checkout_files(root) == {**before, PB.BUMP_LOCK: sha256(b""), PV.INSTALL_LOCK: sha256(b"")}


def test_a_bump_stages_under_a_name_of_its_own_and_refuses_a_linked_manifest(tmp_path, monkeypatch):
    """A link planted at the staging name without its random part is never written through; the manifest keeps its
    mode."""
    root = tool_tree(tmp_path / "repo")
    sentinel = tmp_path / "sentinel"
    sentinel.write_text("sentinel\n")
    sentinel.chmod(0o600)
    for rel in TOOL_FILES:
        (root / rel).with_name(f".{rel.name}.tmp").symlink_to(sentinel)
    modes = {rel: stat.S_IMODE(os.lstat(root / rel).st_mode) for rel in TOOL_FILES}
    serve(monkeypatch, grpcurl("1.10.0"))
    PB.bump(root, "grpcurl")
    assert sentinel.read_text() == "sentinel\n" and stat.S_IMODE(sentinel.stat().st_mode) == 0o600
    assert all(stat.S_ISREG(os.lstat(root / rel).st_mode) for rel in TOOL_FILES)
    assert {rel: stat.S_IMODE(os.lstat(root / rel).st_mode) for rel in TOOL_FILES} == modes
    assert entry(root, "grpcurl").version == "1.10.0"
    assert_agrees(root)
    elsewhere = tmp_path / "tools.yaml"
    elsewhere.write_text((root / PV.MANIFEST).read_text())
    (root / PV.MANIFEST).unlink()
    (root / PV.MANIFEST).symlink_to(elsewhere)
    before = digests(root)
    with pytest.raises(PS.Refused, match=r"content/tools\.yaml .*regular file"):
        PB.bump(root, "garak")
    assert digests(root) == before and (root / PV.MANIFEST).is_symlink()


def test_one_bump_at_a_time_a_second_waits_briefly_then_is_refused(tmp_path, monkeypatch):
    """The lock is held from the first read to the write; the one rename moves a pin and its hash together."""
    root = tool_tree(tmp_path)
    serve(monkeypatch, {**grpcurl("1.10.0"), "https://pypi.org/pypi/garak/json": {"releases": {"0.18.0": [{}]}}})
    monkeypatch.setattr(PB, "BUMP_WAIT", 0.3)
    replace, renamed, go = os.replace, threading.Event(), threading.Event()

    def paused(src, dst):
        replace(src, dst)
        if not renamed.is_set():
            renamed.set()
            go.wait(10)
    monkeypatch.setattr(PB.os, "replace", paused)
    first: list = []
    worker = threading.Thread(target=lambda: first.append(PB.bump(root, "grpcurl")))
    worker.start()
    try:
        assert renamed.wait(10)
        assert (entry(root, "grpcurl").version, entry(root, "grpcurl").sha256) == ("1.10.0", sha256(b"grpcurl tarball"))
        with pytest.raises(PS.Refused, match="another bump"):
            PB.bump(root, "garak")
        assert entry(root, "garak").version == "garak==0.17.0"
    finally:
        go.set()
        worker.join(10)
    assert [b.new for b in first] == ["1.10.0"]
    assert_agrees(root)
    assert PB.bump(root, "garak").new == "0.18.0"
    assert_agrees(root)


def test_a_bump_renames_only_while_no_install_runs(tmp_path, monkeypatch):
    """The install lock is taken after the bump's own, so the two never wait on each other in a circle."""
    root = tool_tree(tmp_path)
    serve(monkeypatch, grpcurl("1.10.0"))
    monkeypatch.setattr(PB, "BUMP_WAIT", 0.3)
    (root / PV.INSTALL_LOCK).parent.mkdir(exist_ok=True)
    held = os.open(root / PV.INSTALL_LOCK, os.O_RDWR | os.O_CREAT, 0o600)
    fcntl.flock(held, fcntl.LOCK_EX)
    before = checkout_files(root)
    try:
        with pytest.raises(PS.Refused, match=r"\.magi/install\.lock"):
            PB.bump(root, "grpcurl")
    finally:
        os.close(held)
    assert checkout_files(root) == {**before, PB.BUMP_LOCK: sha256(b"")}
    assert PB.bump(root, "grpcurl").new == "1.10.0"
    assert_agrees(root)


@pytest.mark.security
@pytest.mark.parametrize("tool", ["grpcurl", "ppmap"])
def test_a_bump_runs_installs_and_commits_nothing_of_what_it_fetched(tmp_path, monkeypatch, tool):
    """The download here is a script that leaves a file if run: it is hashed, never kept or run."""
    from magi import agent as A
    root = tool_tree(tmp_path / "repo")
    ran = tmp_path / "ran"
    payload = f"#!/bin/sh\ntouch {ran}\n".encode()
    commit = hashlib.sha1(b"ppmap 1.3.0").hexdigest()
    upstream = serve(monkeypatch, grpcurl("1.10.0", payload) if tool == "grpcurl" else ppmap_release(commit))
    git = ["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false",
           "-C", str(root)]

    def read(*args: str) -> str:
        return subprocess.run([*git, *args], check=True, capture_output=True, text=True).stdout
    (root / ".gitignore").write_text(".magi/\n")                       # the bump's locks, as the checkout ignores them
    for args in (("init", "-q"), ("add", "-A"), ("commit", "-qm", "the pins")):
        read(*args)
    head, index, before = read("rev-parse", "HEAD"), read("ls-files", "-s"), checkout_files(root)
    started: list[str] = []

    def forbidden(name: str):
        def call(*args, **kwargs):
            started.append(name)
            raise AssertionError(f"the bump called {name}")
        return call
    with monkeypatch.context() as m:                                    # every way to start a process, and to install
        m.setattr(subprocess, "Popen", forbidden("subprocess.Popen"))
        for name in ("system", "fork", "forkpty", "posix_spawn", "posix_spawnp",
                     *(n for n in dir(os) if n.startswith(("exec", "spawn")))):
            if hasattr(os, name):
                m.setattr(os, name, forbidden(f"os.{name}"))
        for owner, name in ((PV, "install"), (PV, "install_tools"), (A.AgentClient, "_install")):
            m.setattr(owner, name, forbidden(name))
        done = PB.bump(root, tool)
    assert started == [] and not ran.exists()
    if tool == "grpcurl":
        assert (done.old, done.new, done.hashed and done.hashed.sha256) == ("1.9.4", "1.10.0", sha256(payload))
        assert f"{ASSETS}/{ASSET}" in upstream.asked                      # the hash is of the download itself
    else:
        assert (done.old, done.new, done.commit, done.hashed) == ("1.2.0", "1.3.0", commit, None)
    after = checkout_files(root)
    assert done.files == TOOL_FILES and set(after) == set(before) | {PB.BUMP_LOCK, PV.INSTALL_LOCK}
    assert {rel for rel in before if after[rel] != before[rel]} == set(TOOL_FILES)
    assert not [p for p in tmp_path.rglob("*") if p.is_file() and payload in p.read_bytes()]
    assert (read("rev-parse", "HEAD"), read("ls-files", "-s")) == (head, index)
    assert sorted(read("status", "--porcelain").splitlines()) == sorted(f" M {rel}" for rel in TOOL_FILES)
    assert_agrees(root)


# ---------------------------------------------------------------- the command

def test_runtime_tools_prints_one_line_per_pinned_tool_and_a_bump_says_what_vouches_for_its_hash(tmp_path, monkeypatch):
    """stdout and stderr are read apart, so a log handler an earlier test left on the root logger changes neither."""
    root = tool_tree(tmp_path)
    monkeypatch.setattr("magi.config.paths.repo_root", lambda: root)
    data, kubelet = b"grpcurl tarball", b"kubeletctl 1.14"
    serve(monkeypatch, {**grpcurl("1.10.0", data), **kubeletctl(None, kubelet),
                        "https://pypi.org/pypi/garak/json": {"releases": {"0.18.0": [{}]}}})
    res = CliRunner().invoke(app, ["runtime", "tools"])
    lines = res.stdout.splitlines()
    pinned = [t for t, s in PV.manifest(root / PV.MANIFEST).items() if s.method != "apt"]
    assert res.exit_code == 1 and [ln.split()[0] for ln in lines if " pinned=" in ln] == pinned
    assert ["grpcurl", "pinned=1.9.4", "latest=1.10.0", "behind"] in [ln.split() for ln in lines]
    assert on_a_line(lines[-1], "3 behind", "--bump")
    res = CliRunner().invoke(app, ["runtime", "tools", "--bump", "grpcurl"])
    out = res.stdout
    assert res.exit_code == 0 and on_a_line(out, "grpcurl", "1.9.4", "1.10.0")
    assert on_a_line(out, f"{GRPCURL_DL}/v1.10.0/{ASSET}", str(len(data))) and on_a_line(out, sha256(data), SUMS)
    assert on_a_line(out, *(str(rel) for rel in TOOL_FILES)) and on_a_line(out, "--apply --only grpcurl")
    res = CliRunner().invoke(app, ["runtime", "tools", "--bump", "kubeletctl"])
    assert res.exit_code == 0 and on_a_line(res.stdout, sha256(kubelet), "recorded")
    res = CliRunner().invoke(app, ["runtime", "tools", "--bump", "garak"])
    assert res.exit_code == 0 and on_a_line(res.stdout, "no hash", "pip")
    res = CliRunner().invoke(app, ["runtime", "tools", "--bump", "grpcurl"])
    assert res.exit_code == 0 and on_a_line(res.stdout, "1.10.0", "nothing written") and len(res.stdout.splitlines()) == 1
    res = CliRunner().invoke(app, ["runtime", "tools", "--bump", "nothing"])
    assert res.exit_code == 2 and "'nothing'" in res.stderr
    res = CliRunner().invoke(app, ["runtime", "tools", "--bump", "cloud-libs"])
    assert res.exit_code == 1 and on_a_line(res.stderr, "nothing written", "upstream: none")
    res = CliRunner().invoke(app, ["runtime", "tools", "--to", "1.0"])
    assert res.exit_code == 2 and on_a_line(res.stderr, "--to", "--bump")
