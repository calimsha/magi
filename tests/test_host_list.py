"""A list of hosts as the operator gives it: `magi scope import FILE`, `magi new --list FILE` and the create page's
file, one `host` entry a host, what a line is refused for, and what the audit trail keeps of the file."""
import pytest
from fixtures.audit import audit_lines
from fixtures.engyaml import doc_of, scoped
from fixtures.frozen import frozen_cfg
from fixtures.web import seeded_client
from typer.testing import CliRunner

from magi.cli.main import app
from magi.commands.core import MAX_UPLOAD
from magi.engagement import loader as LD
from magi.engagement.hostlist import LIST_MAX
from magi.state import EventStore

LISTED = {"kind": "host", "value": "listed.acme.test"}


@pytest.fixture
def d(tmp_path):
    return scoped(tmp_path / "engagements" / "clients", [("host", "listed.acme.test")], type_="external-surface/client")


def _import(d, text: str | bytes, *more: str):
    f = d.parent.parent.parent / "hosts.csv"
    f.write_bytes(text.encode() if isinstance(text, str) else text)
    return CliRunner().invoke(app, ["scope", "import", str(f), *more, "-d", str(d)])


def _hosts(d, section: str = "in") -> list[str]:
    """The section's values, all `host` entries, checked to be the ledger's too."""
    rows = doc_of(d)["scope"][section]
    assert {e["kind"] for e in rows} <= {"host"}
    with EventStore(d) as s:
        assert {r["value"] for r in s.state["scope"] if r["section"] == section} == {e["value"] for e in rows}
    return [e["value"] for e in rows]


def test_a_plain_list_gives_one_host_entry_a_host_and_each_refused_line_its_reason(d):
    said = _import(d, """App.acme.test
https://app.acme.test:8443/login?next=/a,b

192.0.2.7
[2001:db8::7]:443
192.0.2.8/32
listed.acme.test
192.0.2.0/24
192.0.2.1-50
*.acme.test
https://*.acme.test/
ops@acme.test
192.0.2.300
localhost
two.acme.test hosts
127.0.0.1
http://169.254.10.20/
[fe80::1]:443
0.0.0.0
224.0.0.1""")
    assert _hosts(d) == ["listed.acme.test", "app.acme.test", "192.0.2.7", "2001:db8::7", "192.0.2.8"]
    assert said.exit_code == 2                                                    # done, and lines are left out
    first, *refused = said.output.strip().splitlines()
    assert "4 hosts added" in first and "2 duplicates" in first and "13 lines refused" in first
    reasons = {line.rpartition(": line ")[2]: line for line in refused}
    assert set(reasons) == {"8, 9", "10, 11", "12, 15", "13", "14", "16, 17, 18, 19, 20"}
    assert "a special address" in reasons["16, 17, 18, 19, 20"]
    assert "a range" in reasons["8, 9"] and "cidr" in reasons["8, 9"]
    assert "a wildcard" in reasons["10, 11"] and "domain" in reasons["10, 11"]


@pytest.mark.parametrize(("text", "more", "column", "hosts"), [
    ("id,Host,ip\n1,a.acme.test,192.0.2.1\n2,b.acme.test,192.0.2.2\n", (), "Host", ["a.acme.test", "b.acme.test"]),
    ("\ufeffname;address\nfront desk;192.0.2.1\nback office;192.0.2.2\n", (), "address", ["192.0.2.1", "192.0.2.2"]),
    ("host\r\na.acme.test\r\nb.acme.test\r\n", (), "host", ["a.acme.test", "b.acme.test"]),
    ("host\tseen from\na.acme.test\tc.acme.test\n", ("--column", "Seen From"), "seen from", ["c.acme.test"]),
    ('host;"notes, ""old"", owner"\na.acme.test;"x, y"\n', (), "host", ["a.acme.test"]),   # another delimiter in a quoted cell
])
def test_a_csv_is_read_by_the_first_named_column_whose_cells_are_hosts_or_the_one_named(d, text, more, column, hosts):
    said = _import(d, text, *more)
    assert said.exit_code == 0 and f"(column {column})" in said.output, said.output
    assert _hosts(d) == ["listed.acme.test", *hosts]


def test_a_csv_counts_its_lines_as_the_file_has_them(d):
    """A quoted cell of two lines, a blank record and a short one: the refused lines are the file's own numbers."""
    said = _import(d, 'note,host\n"two\nlines",a.acme.test\n,\nshort\nx,10.0.0.0/8\ny,https://a.acme.test/\n')
    assert _hosts(d) == ["listed.acme.test", "a.acme.test"] and "1 duplicates" in said.output
    assert "blank: line 5" in said.output and "cidr entry: line 6" in said.output


@pytest.mark.parametrize(("text", "more", "says"), [
    ("asset,owner\na.acme.test,ops\n", (), ("asset, owner", "--column")),                 # no column of the known names
    ("asset,owner\na.acme.test,ops\n", ("--column", "fqdn"), ("no column fqdn", "asset, owner")),
    ("name,asset\nfront desk,a.acme.test\n", (), ("name, asset", "--column")),            # a known name that holds none
    ("a.acme.test,192.0.2.1\nb.acme.test,192.0.2.2\n", (), ("a.acme.test, 192.0.2.1",)),  # no header
    ('id,host\n1,a.acme.test\n2,"b.acme.test\n3,c.acme.test\n', (), ("from line 3",)),     # a quote left open
    ("10.0.0.0/8\n*.acme.test\n", (), ("0 hosts added", "2 lines refused")),
    ("\n \n", (), ("empty",)),
    (b"PK\x03\x04\0\0", (), ("not a text file",)),
])
def test_a_list_that_gives_no_host_changes_nothing_and_says_why(d, text, more, says):
    said = _import(d, text, *more)
    assert said.exit_code == 2 and doc_of(d)["scope"]["in"] == [LISTED]
    assert "REFUSED" in said.output and all(w in said.output for w in says), said.output


def test_out_writes_exclusions_and_neither_section_takes_a_host_the_other_holds(d):
    said = _import(d, "listed.acme.test\nkept-out.acme.test\n", "--out")
    assert said.exit_code == 2 and "in scope.in" in said.output and "line 1" in said.output
    assert (_hosts(d), _hosts(d, "out")) == (["listed.acme.test"], ["kept-out.acme.test"])
    said = _import(d, "kept-out.acme.test\nnew.acme.test\n")
    assert "in scope.out: line 1" in said.output
    assert (_hosts(d), _hosts(d, "out")) == (["listed.acme.test", "new.acme.test"], ["kept-out.acme.test"])


def _first(d) -> set[str]:
    """The scope.in values marked `first` in the file, checked to be the rows the ledger marks."""
    marked = {e["value"] for e in doc_of(d)["scope"]["in"] if e.get("first")}
    with EventStore(d) as s:
        assert {r["value"] for r in s.state["scope"] if r.get("first") is True} == marked
        assert all("first" not in r for r in s.state["scope"] if r["value"] not in marked) and s.verify()
    return marked


def test_first_marks_the_hosts_of_a_list_and_a_listed_one_and_an_import_without_it_leaves_the_mark(d):
    said = _import(d, "pay.acme.test\nlisted.acme.test\npay.acme.test\n", "--first")
    assert said.exit_code == 0 and "1 hosts added" in said.output and "1 listed already" in said.output
    assert "1 duplicates" in said.output and _first(d) == {"listed.acme.test", "pay.acme.test"}
    said = _import(d, "pay.acme.test\nlisted.acme.test\nother.acme.test\n")
    assert "1 hosts added" in said.output and "2 duplicates" in said.output
    assert _hosts(d) == ["listed.acme.test", "pay.acme.test", "other.acme.test"]
    assert _first(d) == {"listed.acme.test", "pay.acme.test"}
    said = _import(d, "away.acme.test\n", "--first", "--out")
    assert said.exit_code == 2 and "--first" in said.output and _hosts(d, "out") == []


def test_an_entry_a_scope_gate_admitted_takes_no_mark_until_the_operator_declares_it(d):
    gate = "gate.acme.test"
    with EventStore(d) as s:
        LD.record_scope_rule(d, s, gate, "allow", cfg=frozen_cfg(), source="scope-gate", actor="coordinator")
    run = lambda *words: CliRunner().invoke(app, ["scope", *words, "-d", str(d)])
    said = _import(d, f"{gate}\npay.acme.test\n", "--first")
    assert "admitted by a scope gate" in said.output and "line 1" in said.output and _first(d) == {"pay.acme.test"}
    said = run("add", "in", gate, "--first")
    assert said.exit_code == 2 and "admitted by a scope gate" in said.output and _first(d) == {"pay.acme.test"}
    assert run("remove", "in", gate, "--yes").exit_code == 0 and run("add", "in", gate, "--first").exit_code == 0
    assert _first(d) == {gate, "pay.acme.test"}
    with EventStore(d) as s:
        assert next(r["source"] for r in s.state["scope"] if r["value"] == gate) == "operator"


def test_new_takes_a_list_beside_its_scope_lines_and_creates_nothing_from_one_it_cannot_read(tmp_path):
    f = tmp_path / "hosts.txt"
    new = ["new", "--work", "external-surface", "--owner", "client", "--root", str(tmp_path), "--list", str(f)]
    f.write_text("a.acme.test\nlisted.acme.test\n")
    said = CliRunner().invoke(app, [*new, "wide", "--scope", "host listed.acme.test", "--scope", "domain *.acme.test"])
    assert said.exit_code == 0 and "1 hosts added" in said.output and "1 duplicates" in said.output
    assert doc_of(tmp_path / "clients" / "wide")["scope"]["in"] == [
        LISTED, {"kind": "domain", "value": "*.acme.test"}, {"kind": "host", "value": "a.acme.test"}]
    said = CliRunner().invoke(app, [*new, "ranked", "--scope", "host listed.acme.test", "--scope", "first domain *.acme.test"])
    assert said.exit_code == 0 and _first(tmp_path / "clients" / "ranked") == {"*.acme.test"}
    said = CliRunner().invoke(app, [*new, "named", "--list-first", "--scope", "host listed.acme.test", "--scope", "host b.acme.test"])
    assert said.exit_code == 0 and _first(tmp_path / "clients" / "named") == {"a.acme.test", "listed.acme.test"}
    f.write_text("asset,owner\na.acme.test,ops\n")
    said = CliRunner().invoke(app, [*new, "none"])
    assert said.exit_code == 2 and "asset, owner" in said.output and not (tmp_path / "clients" / "none").exists()


def test_the_create_page_uploads_a_wide_csv_and_the_audit_trail_keeps_its_name_and_no_line_of_it(tmp_path):
    """A CSV past the cap of any other file argument; a VPN file of that size is refused still. The trail holds what was
    counted and which lines were refused, never a host or another column's text."""
    c, root, _d = seeded_client(tmp_path, browser=True)
    body = "host,notes\n" + "".join(f"h{i}.acme.test,{'internal remark ' * 40}\n" for i in range(2_000)) + "10.0.0.0/8,x\n"
    assert MAX_UPLOAD < len(body) < LIST_MAX
    form = {"work": "external-surface", "owner": "client", "slug": "acme"}
    refused = c.post("/api/commands/new", data=form, files={"vpn": ("lab.ovpn", body.encode())})
    assert refused.status_code == 400 and "1 MB max" in refused.json()["error"]
    out = c.post("/api/commands/new", data=form, files={"list": ("hosts.csv", body.encode())}).json()
    assert out["ok"] and out["incomplete"] and "2000 hosts added" in out["message"] and "line 2002" in out["message"]
    made = root / "clients" / "acme"
    assert len(_hosts(made)) == 2_000
    assert not [p for p in made.rglob("*") if p.is_file() and b"internal remark" in p.read_bytes()]
    line = audit_lines(root)[-1]
    assert line["action"] == "cmd.new" and line["form"]["list"] == "<file hosts.csv>" and "2000 hosts added" in line["detail"]
    assert "acme.test" not in str(line) and "internal remark" not in (root / ".audit.jsonl").read_text()
