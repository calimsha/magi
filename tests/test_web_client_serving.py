"""How magi-web serves the built client at `/app` and what the client's sources may do: its routes fall back to
`index.html`, which is never stored, hashed assets are cached for good, nothing outside the build is ever served, the
session guards it like every other page, markup reaches the page only through one component, and the path of an
engagement's API resource is built in one place."""
import re

import pytest
from fixtures.content import SRC
from fixtures.web import built_client, login, seeded_client

import magi.web.api as client_api

SECRET = "outside the build"
CLIENT_SRC = SRC / "web" / "client" / "src"
COMMENT = re.compile(r"^\s*(//|/\*|\*)")       # a comment line of a script block, a .ts file or a doc comment


def client_sources() -> dict[str, str]:
    """Every source file of the client (`.vue` and `.ts`), by its path under `src/`."""
    files = [*CLIENT_SRC.rglob("*.vue"), *CLIENT_SRC.rglob("*.ts")]
    assert files
    return {f.relative_to(CLIENT_SRC).as_posix(): f.read_text() for f in files}


@pytest.fixture
def served(tmp_path, monkeypatch):
    """(a logged-in client, the build directory): a fake `dist` with an index, a hashed asset and an unhashed file,
    beside a secret file that a symlink inside the build leads to."""
    dist = built_client(tmp_path / "site", monkeypatch)
    (dist / "favicon.svg").write_text("<svg/>")
    (dist.parent / "secret.txt").write_text(SECRET)
    (dist / "leak.txt").symlink_to(dist.parent / "secret.txt")
    c, _root, _d = seeded_client(tmp_path, browser=True, token="s3cret")
    assert login(c).status_code == 303
    return c, dist


def test_a_client_route_falls_back_to_the_index_which_is_never_stored(served):
    """The page is `no-store`: a browser keeps no page it left in its back-forward cache, whose change stream would
    hold one of the few connections it opens to this origin."""
    c, _dist = served
    for url in ("/app", "/app/", "/app/x/y", "/app/e/labs/box1/findings", "/app/index.html"):
        r = c.get(url)
        assert r.status_code == 200 and "<title>MAGI</title>" in r.text, url
        assert r.headers["cache-control"] == "no-store", url


def test_an_asset_is_served_with_the_cache_header_of_a_hashed_file(served):
    c, _dist = served
    r = c.get("/app/assets/index-abc123.js")
    assert r.status_code == 200 and r.text == "console.log('client')"
    assert r.headers["cache-control"] == "public, max-age=31536000, immutable"
    r = c.get("/app/favicon.svg")                                   # not hashed: asked again, never kept for a year
    assert r.status_code == 200 and r.text == "<svg/>" and r.headers["cache-control"] == "no-cache"


def test_a_missing_asset_is_a_404_not_the_index(served):
    c, _dist = served
    assert c.get("/app/assets/index-gone.js").status_code == 404


def test_nothing_outside_the_build_is_served(served):
    c, dist = served
    outside = str(dist.parent / "secret.txt")
    for url in ("/app/%2e%2e/secret.txt", "/app/..%2fsecret.txt", "/app/%2e%2e%2fsecret.txt",
                "/app/assets/%2e%2e/%2e%2e/secret.txt", "/app/assets/..%2f..%2fsecret.txt", f"/app/{outside}",
                f"/app/%2f{outside.lstrip('/')}", "/app/secret.txt%00", "/app/leak.txt"):
        r = c.get(url)
        assert SECRET not in r.text, url
        assert r.status_code in (200, 404) and (r.status_code == 404 or "<title>MAGI</title>" in r.text), url


def test_the_sign_in_page_gets_its_fonts_from_the_build_without_a_session(tmp_path, monkeypatch):
    """Only the fonts are served without a session, and before a build they are a 404."""
    faces = re.findall(r"url\(/static/fonts/([^)]+)\)", (SRC / "web" / "static" / "login.css").read_text())
    assert len(faces) == 2
    dist = built_client(tmp_path, monkeypatch)
    (dist / "fonts").mkdir()
    for face in faces:
        (dist / "fonts" / face).write_bytes(b"wOF2 " + face.encode())
    c, _root, _d = seeded_client(tmp_path, browser=True, token="s3cret")
    for face in faces:
        r = c.get(f"/static/fonts/{face}", follow_redirects=False)
        assert r.status_code == 200 and r.content == b"wOF2 " + face.encode(), face
        assert r.headers["cache-control"] == "no-cache"
    for url in ("/static/fonts/index.html", "/static/fonts/%2e%2e/index.html", "/static/fonts/..%2findex.html",
                "/static/fonts/%2e%2e%2f%2e%2e/index.html"):
        assert c.get(url, follow_redirects=False).status_code == 404, url
    monkeypatch.setattr(client_api, "CLIENT", tmp_path / "no-dist")
    unbuilt, _root, _d = seeded_client(tmp_path / "again", browser=True, token="s3cret")
    assert unbuilt.get(f"/static/fonts/{faces[0]}", follow_redirects=False).status_code == 404


def test_an_unbuilt_client_is_a_404(tmp_path, monkeypatch):
    monkeypatch.setattr(client_api, "CLIENT", tmp_path / "no-dist")
    c, _root, _d = seeded_client(tmp_path, browser=True, token="s3cret")
    assert login(c).status_code == 303
    r = c.get("/app")
    assert r.status_code == 404


def test_the_client_shows_markup_only_through_its_markdown_component():
    """Text workers and operators wrote reaches the page escaped; only `Markdown.vue` shows markup, the server's
    sanitised `html`."""
    raw = client_sources()
    assert [f for f, text in raw.items() if "v-html" in text] == ["components/magi/Markdown.vue"]
    assert re.findall(r'v-html="([^"]+)"', raw["components/magi/Markdown.vue"]) == ["props.html"]
    for f, text in raw.items():
        assert not re.search(r"\binnerHTML\b|\bouterHTML\b|insertAdjacentHTML|\beval\(|new Function\(", text), f


def test_the_client_builds_every_engagement_api_path_through_engpath():
    """`engPath` quotes the type and slug; a comment line may still name `/api/e/`."""
    code = {f: "\n".join(ln for ln in text.splitlines() if not COMMENT.match(ln)) for f, text in client_sources().items()}
    assert [f for f, text in code.items() if "/api/e/" in text] == ["lib/api.ts"]
    spelled = [ln for ln in code["lib/api.ts"].splitlines() if "/api/e/" in ln]
    assert len(spelled) == 1 and spelled[0].startswith("export const engPath = ")
