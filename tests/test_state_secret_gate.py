"""The store's secret gate: which owners' ledgers gate, which fields are exempt, nested text and the names of known
targets."""

import asyncio

import pytest
from fixtures.commands import operator_ctx, run_with
from fixtures.coordinator import (
    CLEAN,
    FakeRuntime,
    coordinator,
    decide,
    drive_ticks,
    handler_script,
    idle_runtime,
    lab,
    submit_live,
)
from fixtures.engyaml import amend_engagement, scoped
from fixtures.frozen import frozen_cfg
from fixtures.ledger_seed import (
    chainlink,
    deadend,
    gate_open,
    gated_store,
    mk,
    promoted,
    refused,
    ret,
    rows_of,
    seed,
    spawn,
)
from typer.testing import CliRunner

from magi.cli.main import app
from magi.commands import REGISTRY
from magi.coordinator import seeding as SD
from magi.engagement.loader import sync_ledger
from magi.state import EventStore, Refused
from magi.state import gates as GT
from magi.state import lifecycle as LC
from magi.state.requests import request as requested
from magi.state.store import _where


@pytest.mark.security
def test_a_gated_ledger_refuses_a_literal_secret_in_every_free_text_field_and_takes_a_digest_its_line_labels(tmp_path):
    """A 40- or 64-hex run passes where its line names a digest; an unlabelled 64-hex run and a 32-hex run
    never do."""
    s = gated_store(tmp_path, "h1")
    spawn(s, "h1")
    refused(s, {"kind": "handler.return", "scope_item": "h1", "status": "idle", "summary": "key AKIAIOSFODNN7EXAMPLE"}, match="literal secret")
    refused(s, {"kind": "handler.return", "scope_item": "h1", "status": "idle", "notes": "pw AKIAIOSFODNN7EXAMPLE"},
            match="handler.return.notes")
    refused(s, {"kind": "surface.notes", "host": "h1", "notes": "typed AKIAIOSFODNN7EXAMPLE"},
            match="surface.notes.notes")
    refused(s, {"kind": "finding.add", "id": "F", "title": "leak AKIAIOSFODNN7EXAMPLE", "severity": "high", "artifact": "findings/h.md"})
    ret(s, "h1", summary="SQLi confirmed; evidence in evidence/h1.txt")
    # the gate covers every free-text field, not just summary/title/review note
    refused(s, {"kind": "journal", "category": "run", "text": "token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVPmB92K27uhbUJU1p1r_wW1gFWFOEjXk"})
    refused(s, {"kind": "coverage.set", "scope_item": "h1", "note": "pw AKIAIOSFODNN7EXAMPLE"})
    refused(s, deadend("h1", objective="o", failure_signature="x", why="AKIAIOSFODNN7EXAMPLE"))
    refused(s, {"kind": "cleanup.add", "what": "AKIAIOSFODNN7EXAMPLE planted", "cleanup_kind": "artifact"})
    refused(s, {"kind": "fixture.add", "what": "a key", "where": "AKIAIOSFODNN7EXAMPLE", "removal": "delete it"},
            match="fixture.add.where")
    refused(s, {"kind": "gate.open", "scope_item": "h1", "gate_kind": "noise", "next_step": "use AKIAIOSFODNN7EXAMPLE"})
    refused(s, {"kind": "map.upsert_host", "host": "h1", "facts": ["key=AKIAIOSFODNN7EXAMPLE"]})
    # digests are identifiers, not secrets
    s.apply({"kind": "finding.add", "id": "G", "title": "vuln in commit 2fd4e1c67a2d28fced849ee1bb76e7391b93eb12", "severity": "low", "artifact": "findings/g.md"})
    s.apply({"kind": "journal", "category": "session", "text": "artifact sha256 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"})
    refused(s, {"kind": "journal", "category": "session", "text": "nt 31d6cfe0d16ae931b73c59d7e0c089c0"}, match="32-hex")
    refused(s, {"kind": "journal", "category": "session", "text": "dump e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
            match="64-hex run with no digest label")


def test_secret_gate_follows_the_target_owner_only(tmp_path, monkeypatch):
    """The store gates exactly the ledgers whose owner's file sets `secret_gate`, whatever the kind of work; an owner with
    no readable file gates."""
    import re
    import shutil
    from pathlib import Path

    from magi.engagement.loader import load_owner
    from magi.state.store import owner_gates_secrets
    content = tmp_path / "content"
    for held in ("owners", "pipelines"):                 # an owner's file names pipelines (`roe.scan.never`)
        shutil.copytree(Path(__file__).parent.parent / "content" / held, content / held)
    for t, gate in (("lab", "true"), ("client", "false")):
        p = content / "owners" / f"{t}.yaml"
        p.write_text(re.sub(r"(?m)^secret_gate: \w+$", f"secret_gate: {gate}", p.read_text()))
    (content / "owners" / "own.yaml").unlink()
    monkeypatch.setenv("MAGI_CONTENT_DIR", str(content))
    load_owner.cache_clear()
    try:
        assert owner_gates_secrets("lab") and not owner_gates_secrets("client") and owner_gates_secrets("own")
        secret = "key AKIAIOSFODNN7EXAMPLE"
        for work in ("pentest", "osint"):
            lab = mk(tmp_path / f"lab-{work}", type_=f"{work}/lab")
            refused(lab, {"kind": "journal", "category": "operator", "text": secret}, match="literal secret")
            assert lab.secret_gated()
            client = mk(tmp_path / f"client-{work}", type_=f"{work}/client", mode="supervised")
            client.apply({"kind": "journal", "category": "operator", "text": secret})
            assert not client.secret_gated()
        own = mk(tmp_path / "own", type_="osint/own", mode="supervised")
        refused(own, {"kind": "journal", "category": "operator", "text": secret}, match="literal secret")
    finally:
        load_owner.cache_clear()


@pytest.mark.security
def test_an_owner_whose_file_does_not_parse_gates_and_is_logged_once_naming_it(tmp_path, monkeypatch, caplog):
    """An owner's file that is no valid YAML gates, as a missing one does, and the operator learns it from one warning
    naming the owner, however often the store asks."""
    import logging

    from magi.engagement.loader import load_owner
    from magi.state.store import owner_gates_secrets
    owners = tmp_path / "content" / "owners"
    owners.mkdir(parents=True)
    (owners / "unparsed.yaml").write_text("secret_gate: [false\n")
    monkeypatch.setenv("MAGI_CONTENT_DIR", str(owners.parent))
    load_owner.cache_clear()
    try:
        with caplog.at_level(logging.WARNING, logger="magi.state.store"):
            assert all(owner_gates_secrets("unparsed") for _ in range(3))
    finally:
        load_owner.cache_clear()
    assert [r.levelno for r in caplog.records if "'unparsed'" in r.getMessage()] == [logging.WARNING]


@pytest.mark.security
def test_a_ledger_that_records_no_owner_yet_gates_secrets(tmp_path):
    with EventStore(tmp_path, create=True) as s:
        assert s.state["engagement"]["owner"] is None and s.secret_gated()


def test_secret_gate_exempts_only_identifiers_and_gates_nested_text(tmp_path):
    from typing import get_args

    from magi.state.models import NO_GATE_KEYS, AnyEvent
    fields = {n for m in get_args(get_args(AnyEvent)[0]) for n in m.model_fields}
    assert NO_GATE_KEYS <= fields                            # every exemption names a real event field
    assert not NO_GATE_KEYS & {"username", "objective", "tags", "c2_config", "next_stop_condition", "purpose", "os",
                               "agent", "model", "severity", "affected", "found_on", "from_", "to", "target"}
    key = "AKIAIOSFODNN7EXAMPLE"
    s = gated_store(tmp_path, "h1")
    refused(s, {"kind": "cred.set", "cred": "evidence/u.txt", "type": "password", "found_on": "h1", "username": key},
            match="cred.set.username")
    refused(s, {"kind": "setting.set", "key": "roe.contacts", "value": f"/opt/c2?token={key}"}, match="setting.set.value")
    refused(s, {"kind": "map.upsert_host", "host": "h1", "tags": [key]}, match="map.upsert_host.tags")
    refused(s, {"kind": "map.upsert_host", "host": "h1", "ports": [{"port": 80, "notes": key}]}, match="map.upsert_host.ports")
    refused(s, {"kind": "handler.spawn", "scope_item": "h1", "objective": f"use {key}", "stop_condition": "s"},
            match="handler.spawn.objective")
    refused(s, {"kind": "finding.add", "title": "t", "severity": "low", "artifact": "f.md", "affected": f"https://h1/?k={key}"},
            match="finding.add.affected")
    refused(s, {"kind": "lead.add", "scope_item": "h1", "claim": "the export answers anyone", "saw": "a 200 with rows", "name": key,
                "actor": "operator"}, match="lead.add.name")
    refused(s, {"kind": "deadend.add", "objective": "o", "failure_signature": "f", "target": "h1", "deadend_kind": "transient",
                "name": key}, match="deadend.add.name")
    refused(s, {"kind": "cred.set", "cred": "ref:" + key.strip("$").replace(":", "-"), "type": "token", "found_on": "h1"},
            match="cred.set.cred")                       # a ref: id is gated; a path names a file
    s.apply({"kind": "cred.set", "cred": "evidence/aws-key-31d6cfe0d16ae931b73c59d7e0c089c0.txt", "type": "token",
             "found_on": "h1", "username": "svc-backup"})
    s.apply({"kind": "finding.add", "title": "weak tls", "severity": "low", "artifact": "findings/h1-tls.md",
             "affected": "h1:443", "scope_item": "h1"})
    assert s.verify()


def test_a_credentials_origin_a_chain_hop_and_a_dead_ends_target_are_secret_gated_unless_they_name_a_known_target(tmp_path):
    token = "Xk9vQ2mPz8LrT4wN7bYcQw8e3Rt5Yu7Io9Pa"
    long_names = ("srv-prod-web-frontend-01", "my-service-7d4b9c8f6d-x2k9p", "gke-cluster-1-default-pool-8f3a2b1c-x9z7")
    s = gated_store(tmp_path, "10.0.0.5", "10.0.0.6", long_names[0])
    s.apply({"kind": "map.upsert_host", "host": "10.0.0.6", "hostnames": [long_names[1]]})
    s.apply({"kind": "map.upsert_host", "host": long_names[2]})
    cred = {"kind": "cred.set", "cred": "evidence/a.txt", "type": "password"}
    refused(s, {**cred, "found_on": f"10.0.0.5 admin pw {token}"}, match="cred.set.found_on")
    refused(s, {**cred, "found_on": token}, match="cred.set.found_on")
    refused(s, {"kind": "chainlink", "from": "10.0.0.5", "to": f"10.0.0.6 with {token}", "via": "ssh"},
            match="chainlink.to")
    refused(s, {"kind": "chainlink", "from": token, "to": "10.0.0.6", "via": "ssh"}, match="chainlink.from_")
    for i, name in enumerate(long_names):
        s.apply({**cred, "cred": f"evidence/{i}.txt", "found_on": name.upper() if i else name})
        chainlink(s, {"kind": "chainlink", "from": "10.0.0.5", "to": name, "via": "ssh"})
        chainlink(s, {"kind": "chainlink", "from": name, "to": "10.0.0.5", "via": "ssh"})
    s.apply({**cred, "cred": "evidence/u.txt", "found_on": "dc01.corp.local"})   # an unknown short name passes the gate
    dead = deadend("h1", objective="o", failure_signature="f")
    refused(s, {**dead, "target": token}, match="deadend.add.target")
    refused(s, {**dead, "target": f"10.0.0.5 admin pw {token}"}, match="deadend.add.target")
    for target in ("10.0.0.5", "10.0.0.5:37223", long_names[0]):
        s.apply({**dead, "target": target})              # a known target passes the gate whole
    assert [d["target"] for d in s.state["dead_ends"]] == ["10.0.0.5", "10.0.0.5:37223", long_names[0]]
    assert s.verify()


HASHED = "a1b2c3d4e5f60718293a4b5c6d7e8f90"       # a 32-hex run a target's name may hold
NT = "31d6cfe0d16ae931b73c59d7e0c089c0"           # one that is a secret


def _seeded_by_a_run(d) -> None:
    """The coverage of engagement `d` seeded as a run's start does."""
    c = coordinator(d, idle_runtime())
    SD.seed(c)
    c.close()


def _declared(tmp_path):
    """`magi new --scope <host>`, then a run's start."""
    row, root = f"{HASHED}.lambda-url.us-east-1.on.aws", tmp_path / "engagements"
    res = CliRunner().invoke(app, ["new", "acme", "--work", "pentest", "--owner", "client", "--root", str(root), "--scope", row])
    assert res.exit_code == 0, res.output
    d = root / "clients" / "acme"
    _seeded_by_a_run(d)
    return d, row, [row]


def _refused_entry(tmp_path):
    """An entry of engagement.yaml whose note holds a secret: the ledger refuses the entry, a run's start seeds its
    row from the file."""
    row = f"{HASHED}.lambda-url.us-east-1.on.aws"
    d = amend_engagement(lab(tmp_path, mode="supervised", type_="client"),
                         scope={"in": [{"kind": "host", "value": row, "note": f"nt {NT}"}]})
    _seeded_by_a_run(d)
    return d, row, []


def _promoted(command):
    def make(tmp_path):
        """A name under a `*.` domain entry, no entry and no map host of its own, promoted by `command`."""
        row = f"{HASHED}.acme.test"
        d = scoped(tmp_path, [("domain", "*.acme.test")], type_="client")
        _seeded_by_a_run(d)
        with EventStore(d) as s:
            for asset in (row, "www.acme.test"):
                s.apply({"kind": "inventory.upsert", "asset": asset, "cls": "in", "evidence": "the registrant"})
            args = {"asset": f"{row},www.acme.test"} if command == "inventory-promote" else {"name": row.upper()}
            said = run_with(REGISTRY[command], operator_ctx(d, s), **args)
            assert ": applied" in said, said
        return d, row, ["*.acme.test"]
    return make


@pytest.mark.parametrize("make", [
    pytest.param(_declared, id="declared"), pytest.param(_refused_entry, id="its-entry-refused"),
    pytest.param(_promoted("inventory-promote"), id="inventory-promotion"),
    pytest.param(_promoted("scope-promote"), id="scope-promotion")])
def test_every_row_a_run_makes_goes_by_its_name_past_the_gate(tmp_path, make):
    """On a gated type a target whose name holds a 32-hex run is recorded, held and denied by that name however its
    row was made, a scope entry or a map host of its name or not. A finding of it names its pod files, which start with
    that name; what follows the name in a file's name is read."""
    d, row, scope = make(tmp_path)
    assert row in rows_of(d)
    with EventStore(d) as s:
        assert [x["value"] for x in s.state.get("scope") or []] == scope
        gate_open(s, row, "write a marker file")
    assert submit_live(d, {"cmd": "hold", "target": row}).startswith("recorded")
    with EventStore(d) as s:
        held = LC.row_held(s.state, next(r for r in s.state["coverage"] if r["scope_item"] == row))
        assert held is not None and held["ask"] == GT.HOLD and row in held["next_step"]
        s.apply({"kind": "cred.set", "cred": "evidence/a.txt", "type": "password", "found_on": row})
        said = run_with(REGISTRY["deny"], operator_ctx(d, s), target=row, step="write a marker file",
                        note=f"too noisy for {row}")
        assert ": recorded" in said or ": applied" in said, said
        found = {"kind": "finding.add", "severity": "low", "scope_item": row, "artifact": f"evidence/{row}-check.txt"}
        for name in (f"{row}-Xk9vQ2mPz8LrT4wN7bYcQw8e3Rt5Yu7Io9Pa", f"{NT}-{row}-draft"):
            refused(s, {**found, "title": "weak tls", "draft": f"findings/{name}.md"}, match="finding.add.draft looks like")
        refused(s, {**found, "title": f"as {row}-check.md shows, nt {NT}"}, match="finding.add.title looks like")
        s.apply({**found, "title": f"weak tls, as {row}-check.md shows", "draft": f"findings/{row}-draft.md"})
        assert s.verify()


@pytest.mark.parametrize("choice", ["target", "vhost"])
def test_an_approved_new_host_gate_records_its_decision_and_an_outcome_that_names_the_host(tmp_path, choice):
    """The host is a name under a `*.` domain entry that holds a 32-hex run."""
    host, first = f"{HASHED}.acme.test", "10.0.0.5"
    d = scoped(tmp_path, [("domain", "*.acme.test"), ("host", first)], type_="client")
    script, _ = handler_script({"status": "parked", "gate": ("new-host", "api host in the bundle", host)}, CLEAN)
    rt = FakeRuntime(script)
    c = coordinator(d, rt, wait_for_operator=False)
    SD.seed(c)
    promoted(c.store, c.eng, first)
    asyncio.run(drive_ticks(c, 12))
    if choice == "vhost":
        c.apply({"kind": "map.upsert_host", "host": first, "hostnames": [host]})
    c.close()
    decide(d, first, "approved", choice=choice)
    c = coordinator(d, rt, wait_for_operator=False)
    asyncio.run(drive_ticks(c, 1))
    c.close()
    with EventStore(d) as s:
        assert not [g for g in s.state["gates"]["open"] if g["kind"] == "new-host" and g["status"] == "pending"]
        [told] = [e for e in s.log.events() if e["kind"] == "gate.decide"]
        assert told["status"] == "approved" and host in told["outcome"]
        assert (host in rows_of(d)) == (choice == "target")


def _request(events, **kw) -> dict:
    return {**requested(events, **kw), "actor": "operator"}


# a field of an event -> the event that holds a text in it, on row `si`
FIELDS = {
    "request.word": lambda si, text: _request([{"kind": "coverage.set", "scope_item": si, "prioritised": True}], word=text),
    "gate.decide.outcome": lambda si, text: {"kind": "gate.decide", "scope_item": si, "status": "approved",
                                             "next_step": "write a marker file", "outcome": text},
    "journal.text": lambda si, text: {"kind": "journal", "category": "run", "text": text},
    "scope.add.note": lambda si, text: {"kind": "scope.add", "section": "in", "entry_kind": "host", "note": text,
                                        "value": "app.acme.test", "source": "operator"},
    "request.events": lambda si, text: _request([{"kind": "cred.set", "cred": "evidence/a.txt", "type": "password",
                                                  "username": text}]),
}


@pytest.mark.parametrize("field", FIELDS)
def test_a_text_is_read_but_for_the_whole_words_that_name_a_target(tmp_path, field):
    """A 32-hex secret beside a target's name, glued to it or in a word that names no target is refused; a name
    a worker recorded of a map host exempts nothing."""
    row, repo = f"{HASHED}.lambda-url.us-east-1.on.aws", f"git.example/acme/{HASHED}"
    s = gated_store(tmp_path, row, "10.0.0.5", repo)
    gate_open(s, row, "write a marker file")
    s.apply({"kind": "map.upsert_host", "host": "10.0.0.5", "hostnames": [NT]})
    head = s.state["last_seq"]
    for text in (f"{row} nt {NT}", f"https://admin:{NT}@{row}/", f"https://{row}/?key={NT}", f"https://{row}/{NT}",
                 f"{NT}-{row}", f"{NT}.{row}", f"{row}.{NT}", f"{row}_{NT}", f"{repo}/{NT}", f"nt {NT}",
                 f"pw{row}", f"{row}-pw", f"{row}.pw",
                 f"{NT}.acme.test", f"{HASHED}.acme.test", HASHED):
        refused(s, FIELDS[field](row, text), match=f"{field} looks like a literal secret")
    assert s.state["last_seq"] == head
    s.apply(FIELDS[field](row, f"{row.upper()},{repo} https://{row}:8443/login, on {row}."))
    assert s.state["last_seq"] == head + 1


def test_a_refusal_says_which_text_of_the_event_holds_the_secret_and_quotes_none_of_it(tmp_path):
    """The field, the text of it, its place there and what to write instead, a target's name counted as it is written."""
    s = gated_store(tmp_path, "www.acme.test")
    for facts, place in (([{"what": "http:80", "value": "status 200"}, {"what": "etag", "value": f"www.acme.test sends {NT} on /"}], "32-hex hash, 32 characters at line 1, character 26, after \"… sends\", before \"on …\", in facts[2]"),
                         ([{"what": f"etag {NT}", "value": "x"}], "characters at line 1, character 1, in facts[1]")):
        with pytest.raises(Refused) as e:
            s.apply({"kind": "map.upsert_host", "host": "www.acme.test", "facts": facts})
        said = str(e.value)
        assert said.startswith("map.upsert_host.facts looks like a literal secret (")
        assert f"{place})" in said and "first few characters" in said and NT[:4] not in said and NT[-4:] not in said
    assert _where(("events", 1, NT, "xoxb" + "-abcdefghij")) == "events[1].….…"


def test_a_scope_entry_is_read_but_for_the_host_it_names_and_an_entry_recorded_can_be_removed(tmp_path):
    """A secret in an entry's URL beside the host is refused, and so are a secret `facet.answer` value and a `ref:`
    id that is a target's name."""
    host = f"{HASHED}.acme.test"
    s = gated_store(tmp_path)

    def scope(kind, section, value):
        entry = "url" if "://" in value else "domain" if value.startswith("*.") else "host"
        return {"kind": f"scope.{kind}", "section": section, "entry_kind": entry, "value": value, "source": "operator"}

    for section in ("out", "in"):
        for value in (f"*.{host}", f"https://{host}/app", host):
            s.apply(scope("add", section, value))
            s.apply(scope("remove", section, value))
            assert not s.state.get("scope")
    s.apply(scope("add", "in", host))
    head = s.state["last_seq"]
    for url in (f"https://{host}/?key={NT}", f"https://admin:{NT}@{host}/", f"https://{host}/{NT}"):
        refused(s, scope("add", "in", url), match="scope.add.value")
    refused(s, {"kind": "facet.answer", "scope_item": "h1", "facet": "FT-1", "value": NT, "evidence": "evidence/a.txt",
                "actor": "operator"}, match="facet.answer.value")
    cred = {"kind": "cred.set", "cred": f"ref:{host}", "type": "password"}
    refused(s, cred, match="cred.set.cred")
    refused(s, _request([cred]), match="request.events")
    assert s.state["last_seq"] == head


@pytest.mark.security
def test_c2_a_clients_repository_pinned_to_a_full_sha_is_recorded_and_a_secret_in_its_note_is_refused(tmp_path):
    """C2: on a client the settings sync records a repository with the full SHA engagement.yaml pins it to, an
    identifier. The same entry with a secret in its note is refused for the note, and nothing of it is recorded."""
    sha = "3f2a9c1b7d5e4f60812a3b4c5d6e7f8091a2b3c4"

    def pinned(name: str, note: str):
        entry = {"kind": "repo", "value": "github.com/acme/app", "commit": sha, "note": note}
        return amend_engagement(lab(tmp_path / name, mode="supervised", type_="client"), scope={"in": [entry]})

    d = pinned("clean", "the release the client named")
    with EventStore(d) as s:
        sync_ledger(d, s, cfg=frozen_cfg())
        assert [(x["value"], x["commit"]) for x in s.state["scope"]] == [("github.com/acme/app", sha)]
        assert s.verify()
    d = pinned("secret", f"nt {NT}")
    with EventStore(d) as s:
        with pytest.raises(Refused, match=r"scope\.add\.note looks like a literal secret"):
            sync_ledger(d, s, cfg=frozen_cfg())
        assert not s.state.get("scope")


def test_a_finding_recorded_by_its_artifact_alone_is_gated_as_the_draft_its_review_names(tmp_path):
    """A review names such a finding by its artifact's pod path, so an artifact that is a finding draft passes the
    gate as that path; any other artifact stays exempt."""
    path = "/workspace/findings/acme-Ab12Cd34Ef56Gh.md"
    alone = {"kind": "finding.add", "title": "acme", "artifact": path, "scope_item": "h1"}
    s = gated_store(tmp_path / "client", "h1")
    refused(s, alone, match="finding.add.artifact")
    assert s.state["findings"] == []
    s.apply({**alone, "artifact": "findings/h1-tls.md"})
    s.apply({"kind": "finding.review", "id": "F-001", "draft": "findings/h1-tls.md", "verdict": "accept"})
    s.apply({**alone, "draft": path})
    s.apply({"kind": "finding.review", "id": "F-002", "draft": path, "verdict": "accept"})
    s.apply({**alone, "artifact": "evidence/acme-Ab12Cd34Ef56Gh.txt"})
    assert [f["review"] for f in s.state["findings"]] == ["accept", "accept", "pending"]
    assert s.verify()
    lab = mk(tmp_path / "lab")
    lab.apply(alone)
    lab.apply({"kind": "finding.review", "id": "F-001", "draft": "findings/acme-Ab12Cd34Ef56Gh.md", "verdict": "accept"})
    assert lab.state["findings"][0]["review"] == "accept"


def test_a_request_reads_each_of_its_events_with_its_own_exemptions_and_its_word_past_the_target_it_names(tmp_path):
    """`/hold` and `/deny` name a row whose name holds a 32-hex run and are recorded; a `/deny` note holding one is
    refused."""
    row = "a1b2c3d4e5f60718293a4b5c6d7e8f90.lambda-url.us-east-1.on.aws"
    d = lab(tmp_path, hosts=(row,), mode="supervised", type_="client")
    with seed(d, row) as s:
        gate_open(s, row, "write a marker file")
    assert submit_live(d, {"cmd": "hold", "target": row}).startswith("recorded")
    with EventStore(d) as s:
        held = LC.row_held(s.state, s.state["coverage"][0])
        assert held is not None and held["ask"] == GT.HOLD and row in held["next_step"]
        head = s.state["last_seq"]
        with pytest.raises(Refused, match="32-hex"):
            run_with(REGISTRY["deny"], operator_ctx(d, s), target=row, step="write a marker file",
                     note="nt 31d6cfe0d16ae931b73c59d7e0c089c0")
        assert s.state["last_seq"] == head
        said = run_with(REGISTRY["deny"], operator_ctx(d, s), target=row, step="write a marker file", note="too noisy")
        assert said.endswith(": recorded, the coordinator's next pass applies it"), said


def test_a_request_records_no_credential_field_of_its_events_that_the_detector_recognises(tmp_path):
    key = "AKIAIOSFODNN7EXAMPLE"
    s = gated_store(tmp_path, "h1")
    head = s.state["last_seq"]
    for field in ("cred", "credential"):
        with pytest.raises(Refused, match="request.events"):
            s.apply(requested([{"kind": "cred.set", field: key, "type": "token", "found_on": "h1"}]), actor="operator")
    assert s.state["last_seq"] == head
    s.apply(requested([{"kind": "cred.set", "cred": "evidence/u.txt", "type": "token", "found_on": "h1"}]), actor="operator")
