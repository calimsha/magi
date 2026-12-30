"""One reading of the host a text names (`magi.addresses.host_of`, `host_text`): every reader of a URL's,
`user@host`'s or `host:port`'s host agrees on a fixed set of destinations, and the readers the ledger records from
match the plain `urlsplit` readings kept here as references."""
import itertools
import re
from urllib.parse import urlsplit, urlunsplit

import pydantic
import pytest

from magi.addresses import address_key, host_of, host_text
from magi.engagement.loader import infer_scope_kind
from magi.engagement.models import LoginCheck, ScopeEntry
from magi.exec.extract import hosts as H
from magi.ingest import nuclei, urllist
from magi.ingest import web as W
from magi.pods.pins.upstream import Source
from magi.state import inventory as IV
from magi.state import models as M
from magi.state import replies as RP
from magi.state.tracks import hostkey

# (text, host as written, host as hosts compare)
TABLE = [
    # a URL: its userinfo, port, path, query and fragment are not the host
    ("https://u:p@Acme.HTB.:8443/x?y=1#z", "Acme.HTB.", "acme.htb"),
    ("HTTP://Acme.HTB", "Acme.HTB", "acme.htb"),
    ("http://root@10.0.0.5:22", "10.0.0.5", "10.0.0.5"),
    ("git+ssh://git@github.com/org/app.git", "github.com", "github.com"),
    ("http://10.0.0.5/a@b", "10.0.0.5", "10.0.0.5"),            # an `@` in the path is no userinfo
    ("https://h?x=1", "h", "h"),                                 # the authority ends at `?` and `#` as at `/`
    ("https://h#frag", "h", "h"),
    ("https://a@b@c/", "c", "c"),                                # the host follows the last `@`
    ("https://[2001:DB8::1]:8443/a", "[2001:DB8::1]", "2001:db8::1"),
    # user@host, host:port and a track key
    ("user@host", "host", "host"),
    ("admin:pw@app.example/x", "app.example", "app.example"),
    ("host:22", "host", "host"),
    ("host:", "host", "host"),
    ("host:abc", "host", "host"),                                # a port is dropped, never judged
    ("acme.htb#auth", "acme.htb", "acme.htb"),
    ("10.0.0.5#infra", "10.0.0.5", "10.0.0.5"),
    ("[::1]#infra", "[::1]", "::1"),
    ("git@github.com:org/repo.git", "github.com", "github.com"),
    ("10.0.0.0/24", "10.0.0.0", "10.0.0.0"),
    ("*.example.com", "*.example.com", "*.example.com"),
    # IPv6: brackets with and without a port, an address with none, mapped and zoned ones
    ("[::1]:443", "[::1]", "::1"),
    ("[::1]", "[::1]", "::1"),
    ("::1", "::1", "::1"),
    ("2001:DB8::1", "2001:DB8::1", "2001:db8::1"),
    ("fd00::/64", "fd00::", "fd00::"),
    ("::ffff:10.0.0.5", "::ffff:10.0.0.5", "10.0.0.5"),
    ("[::ffff:10.0.0.5]:443", "[::ffff:10.0.0.5]", "10.0.0.5"),
    ("http://[::FFFF:A00:5]/", "[::FFFF:A00:5]", "10.0.0.5"),
    ("FE80::1%eth0", "FE80::1%eth0", "fe80::1"),
    ("[fe80::1%25eth0]:80", "[fe80::1%25eth0]", "fe80::1"),
    # case, a trailing dot, an address that is only a name when written with a zero
    ("ACME.HTB", "ACME.HTB", "acme.htb"),
    ("acme.htb.", "acme.htb.", "acme.htb"),
    ("acme.htb.:8443", "acme.htb.", "acme.htb"),
    ("10.0.0.5.", "10.0.0.5.", "10.0.0.5"),
    ("  host  ", "host", "host"),
    ("010.0.0.5", "010.0.0.5", "010.0.0.5"),
]

# text that names no host
NONE = [
    "", "   ", "@", "user@", "http://", "https://@/x", "file:///etc/passwd", "/workspace/proj", "//host/share", ":80",
    "#slug", "?q=1", "[::1", "::1]", "[]", "[abc]", "[10.0.0.5]x", "[::1]x", "a[b]", "a b", "a\\b", "a\tb",
    "host\x00", "host:80:90", "1:2:3", "::::", "2001:db8:::1", "a:b:c",
]


@pytest.mark.parametrize(("text", "written", "compared"), TABLE)
def test_host_of_reads_a_url_user_at_host_host_port_and_an_address_alike(text, written, compared):
    assert host_text(text) == written
    assert host_of(text) == compared
    assert host_of(compared) == compared                      # a host reads as itself
    assert address_key(compared) is None or host_of(written) == address_key(compared)


@pytest.mark.parametrize("text", NONE)
def test_text_that_names_no_host_has_none(text):
    assert host_text(text) is None
    assert host_of(text) is None


def test_a_host_of_dots_alone_is_no_host_as_hosts_compare():
    assert host_text(".") == "."
    assert host_of(".") is None


# the destinations a client reaches, each as its spellings in a URL
URLS = {
    "acme.htb": ["http://acme.htb", "https://Acme.HTB:8443/a?b=1#c", "HTTP://ACME.HTB./x", "https://acme.htb.:443",
                 "http://acme.htb:80/a@b"],
    "10.0.0.5": ["http://10.0.0.5", "https://10.0.0.5:8443/x", "http://[::ffff:10.0.0.5]/", "https://[::FFFF:A00:5]:8443/x",
                 "http://10.0.0.5./"],
    "2001:db8::1": ["http://[2001:db8::1]/", "https://[2001:DB8::1]:8443/x?y=1", "http://[2001:db8:0:0:0:0:0:1]",
                    "http://[2001:db8::1%25eth0]/"],
}
WITH_USER = {
    "acme.htb": ["https://u:p@Acme.HTB.:8443/x", "http://svc@acme.htb/", "http://a@b@acme.htb/"],
    "10.0.0.5": ["http://root@10.0.0.5:22", "http://u@[::ffff:10.0.0.5]/"],
    "2001:db8::1": ["https://u:p@[2001:DB8::1]:8443/x"],
}


def _inventory(url):
    """The host of the asset `url` is recorded as (an asset has no query or fragment)."""
    return IV.host(found[0]) if (found := IV.keyed(url.partition("#")[0].partition("?")[0])) is not None else None


def _canonical(spelled):
    """A reader's as-written output, compared as hosts compare."""
    return host_of(spelled)


def _login_check(url):
    try:
        return LoginCheck(url=url, success="ok").host
    except pydantic.ValidationError:
        return None                                    # a URL the login check's own pattern refuses names no form


def _scope_entry(url):
    try:
        return ScopeEntry(kind="url", value=url).host
    except pydantic.ValidationError:
        return None                                    # a URL the entry's own pattern refuses is no entry


URL_READERS = {
    "addresses.host_of": host_of,
    "inventory.host(keyed)": _inventory,
    "web.endpoint": lambda u: W.endpoint(u)[0],
    "urllist._url": lambda u: found[0] if (found := urllist._url(u, False)) else None,
    "replies._address": lambda u: found[1] if (found := RP._address(u)) else None,
    "ScopeEntry(url).host": _scope_entry,
    "LoginCheck.host": _login_check,
    "Source(url).host": lambda u: Source("url", u).host,
    "tracks.hostkey": lambda u: hostkey(u) or None,
    "exec hosts.host_of": lambda u: _canonical(H.host_of(u)),
}
NO_USERINFO = {"inventory.host(keyed)", "LoginCheck.host"}    # an asset with a user is no asset, nor a login form's URL
VALIDATING = {"ScopeEntry(url).host", "LoginCheck.host"}     # a model that refuses a spelling of its own has no host of it


def test_every_reader_of_a_urls_host_reaches_one_host_whatever_its_spelling():
    """A destination spelled with another case, a trailing dot, an IPv4-mapped address or brackets is one host to
    every reader of a URL."""
    for host, spellings in URLS.items():
        for spelled in spellings:
            for name, read in URL_READERS.items():
                got = read(spelled)
                assert got == host or (got is None and name in VALIDATING), (name, spelled)
    for host, spellings in WITH_USER.items():
        for spelled in spellings:
            for name, read in URL_READERS.items():
                if name not in NO_USERINFO:
                    assert read(spelled) == host, (name, spelled)


HOST_PORTS = {
    "acme.htb": ["acme.htb", "ACME.HTB.", "acme.htb:8443"],
    "10.0.0.5": ["10.0.0.5", "10.0.0.5:22", "[::ffff:10.0.0.5]:22", "::ffff:10.0.0.5"],
    "2001:db8::1": ["[2001:db8::1]:8443", "[2001:DB8::1]", "2001:db8::1"],
}


def test_every_reader_of_a_host_or_a_host_and_port_reaches_one_host():
    """The parsers that take `host`, `host:port` or `[v6]:port` (nuclei's matched-at, the nuclei file's host field) read
    one host as `host_of` does, and so does the scope check's reading of a variable's value."""
    for host, spellings in HOST_PORTS.items():
        for spelled in spellings:
            assert nuclei._host_port(spelled)[0] == host, spelled
            assert host_of(spelled) == host, spelled
            assert _canonical(H.host_of(spelled)) == host, spelled


def test_a_scope_entry_s_url_is_read_for_its_host_as_every_other_reader_reads_it():
    """A bracketed IPv6 loopback and `localhost.` make a local instance; a URL with no host, or a wildcard, is
    refused."""
    assert infer_scope_kind("http://[::1]:8080/x") == "local_instance"
    assert infer_scope_kind("http://LOCALHOST./") == "local_instance"
    assert infer_scope_kind("http://[2001:db8::1]/") == "url"
    entry = ScopeEntry(kind="local_instance", value="http://[::1]:8080/")
    assert (entry.host, entry.matcher) == ("::1", ("host", "::1"))
    with pytest.raises(pydantic.ValidationError, match="names no host"):
        ScopeEntry(kind="url", value="https://@/x")
    with pytest.raises(pydantic.ValidationError, match="not a wildcard"):
        ScopeEntry(kind="url", value="https://*.example.com/")


def test_the_scope_checks_variable_reader_keeps_what_no_reader_can_take_apart_whole():
    """A shape the reader does not know is returned as written, never dropped: the scope check then refuses it as a
    name it cannot place, and the path of a URL-less value is never read for a host."""
    for value, read in [("10.0.0.5:22", "10.0.0.5"), ("u@h:22", "h"), ("[::1]:80", "[::1]"), ("::1", "::1"),
                        ("10.0.0.0/24", "10.0.0.0/24"), ("fd00::1/64", "fd00::1/64"), ("s3://bucket/k", ""),
                        ("http://u@H:80/x", "H"), ("h/a@b", "h"), ("a:b:c", "a:b:c"), ("a b:80", "a b:80"),
                        ("[abc", "[abc"), ("evil.com;id", "evil.com;id")]:
        assert H.host_of(value) == read, value


# --- the readers whose output the ledger records, against reference readings ------------------------------------

SCHEMES = ["", "http://", "https://", "HTTP://", "ssh://", "s3://", "x:/"]
USERINFO = ["", "u@", "u:p@", "a@b@", "u p@"]
NAMES = ["acme.htb", "Acme.HTB", "acme.htb.", "ACME.HTB.", "a_b.c-d.test", "app", "10.0.0.5", "10.0.0.5.", "010.0.0.5",
         "256.1.1.1", "0x7f.1", "*.example.com", "*", "-a-", "..", "xn--bcher-kva.example", "bücher.example", "ex%41mple.com",
         "a$b", "${H}", "a;id", "a,b"]
ADDRESSES = ["2001:db8::1", "2001:DB8::1", "::1", "::", "::ffff:10.0.0.5", "fe80::1%eth0"]
BRACKETED = ["[::1]", "[2001:db8::1]", "[2001:DB8::1]", "[::ffff:10.0.0.5]", "[::FFFF:A00:5]", "[fe80::1%25eth0]"]
GARBAGE = ["", "a b", "a\\b", "a\tb", "a\nb", "[abc]", "[::1", "::1]", "[]", "[", "]", "1:2:3", "host:80", "[::1]x"]
PORTS = ["", ":", ":80", ":0", ":99999", ":abc", ":80:90"]
PATHS = ["", "/", "/x", "/x/y.git", "/x?y=1", "#f", "/x#f", "/a@b", "/x y", "?q", ":/p"]
TRACKS = ["", "#auth", "#chain-2"]


def _texts(hosts, *, ports=PORTS, paths=PATHS, schemes=SCHEMES, tracks=("",)):
    return [f"{s}{u}{h}{p}{a}{t}" for s, u, h, p, a, t in itertools.product(schemes, USERINFO, hosts, ports, paths, tracks)]


def _old_hostkey(value: str) -> str:
    s = value.strip()
    if "://" in s:
        s = s.split("://", 1)[1]
    s = s.split("/")[0].split("#")[0].rsplit("@", 1)[-1]
    if s.startswith("["):
        return s.split("]")[0] + "]"
    return s.split(":")[0].strip()


def _old_keyed_url(raw: str) -> str | None:
    try:
        u = urlsplit(raw)
        port = u.port
    except ValueError:
        return None
    h = IV.keyed_host(u.hostname or "")
    if not u.scheme or h is None or u.username is not None or u.query or u.fragment or re.search(r"\s", raw):
        return None
    netloc = f"[{h}]" if ":" in h else h
    return f"{u.scheme}://{netloc}{'' if port is None else f':{port}'}{'' if u.path == '/' else u.path}"


def _old_keyed(raw: str) -> tuple[str, str] | None:
    text = raw.strip()
    if "://" in text:
        return None if (url := _old_keyed_url(text)) is None else (url, "url")
    if (h := IV.keyed_host(text)) is None:
        return None
    return h, "address" if address_key(h) is not None else "name"


def _old_host(asset: str) -> str:
    return (urlsplit(asset).hostname or "") if "://" in asset else asset


def _old_endpoint(url: str) -> tuple[str, M.PortSpec, str] | None:
    try:
        u = urlsplit(url)
        port = u.port
    except ValueError:
        return None
    if u.scheme not in W.SCHEMES or not u.hostname:
        return None
    netloc = u.netloc.rpartition("@")[2]
    if netloc != u.netloc:
        url = urlunsplit(u._replace(netloc=netloc))
    spec = M.PortSpec(port=W.SCHEMES[u.scheme] if port is None else port, state="open", service=u.scheme)
    try:
        return W.map_host(u.hostname), spec, W.what_text(url)
    except ValueError:
        return None


def _new_endpoint(url: str) -> tuple[str, M.PortSpec, str] | None:
    try:
        return W.endpoint(url)
    except ValueError:
        return None


def test_an_inventory_key_and_the_host_of_a_recorded_asset_are_what_they_were():
    """`keyed` and `host` agree with the reference readings on every text, so an asset is never keyed another way."""
    seen = 0
    for text in _texts([*NAMES, *ADDRESSES, *BRACKETED, *GARBAGE], ports=PORTS[:4], paths=PATHS[:7]):
        found = IV.keyed(text)
        assert found == _old_keyed(text), text
        if found is not None:
            seen += 1
            assert IV.host(found[0]) == _old_host(found[0]), text
    assert seen > 1000                                        # the set holds recordable assets, not only refusals


def test_the_map_host_of_a_request_url_and_its_port_and_what_are_what_they_were():
    """`web.endpoint` gives the map host, port and what that the reference reading gives, and refuses what it
    refuses."""
    seen = 0
    for text in _texts([*NAMES, *ADDRESSES, *BRACKETED, *GARBAGE], schemes=SCHEMES[:4], ports=PORTS[:6], paths=PATHS[:8]):
        new = _new_endpoint(text)
        assert new == _old_endpoint(text), text
        seen += new is not None
    assert seen > 1000


def test_the_tracks_host_key_is_the_host_as_hosts_compare_for_every_value_a_row_name_or_a_target_can_be():
    """`hostkey`, the spelling a row's names and a credential's target keys are recorded under, is `host_of` for every
    value, and "" for one that names no host."""
    hosts = [n for n in NAMES if n not in ("..",)] + BRACKETED
    texts = _texts(hosts, ports=PORTS[:6], paths=PATHS[:9], schemes=SCHEMES[:6], tracks=TRACKS)
    texts += _texts(ADDRESSES, ports=[""], paths=PATHS[:9], schemes=SCHEMES[:6], tracks=TRACKS)    # a port is part of it
    for text in texts:
        assert hostkey(text) == (host_of(text) or ""), text
    assert len(texts) > 100_000


@pytest.mark.parametrize(("text", "key"), [
    ("Acme.HTB.", "acme.htb"), ("https://Acme.HTB.:8443/x#auth", "acme.htb"), ("Acme.HTB.#auth", "acme.htb"),
    ("[::1]", "::1"), ("http://[::1]:8080/", "::1"), ("2001:DB8::1", "2001:db8::1"), ("2001:db8::1#infra", "2001:db8::1"),
    ("::ffff:10.0.0.5", "10.0.0.5"), ("http://[::FFFF:A00:5]/", "10.0.0.5"), ("fe80::1%eth0", "fe80::1"), ("a b", ""),
])
def test_the_host_key_of_a_spelling_is_its_canonical_host(text, key):
    assert hostkey(text) == key


@pytest.mark.parametrize(("text", "before", "after"), [
    ("https://h?x=1", "h?x=1", "h"),                          # the authority ends at `?`, not only at `/`
    ("http://a?@b/", "b", "a"),
    ("app.test/p?u=http://q", "q", "app.test"),               # a `://` later in a text with no scheme is no scheme
    ("h:80:90", "h", ""),                                     # more than one colon in text that is no IPv6 address
    ("2001:db8:::1", "2001", ""),
    ("a b", "a b", ""),                                       # a blank, control character or backslash in the host
    ("a\\b", "a\\b", ""),
    ("[abc]", "[abc]", ""),                                   # a bracket that holds no IPv6 address, or is not closed
    ("[::1", "[::1]", ""),
    ("[::1]x", "[::1]", ""),
])
def test_the_host_key_of_text_no_scope_item_holds_is_read_as_a_url_is(text, before, after):
    """Texts where `hostkey` and `_old_hostkey` differ: none is a scope item or a row's name, but a finding's
    free-text asset or a hop's endpoint can be one."""
    assert _old_hostkey(text) == before
    assert hostkey(text) == after
