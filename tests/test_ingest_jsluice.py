"""The secrets jsluice names in the scripts a listing kept (`ingest/jsluice.py`), as a listing's job leaves them."""
import json

import pytest
from fixtures.autoingest import Worker

from magi.ingest import ingest
from magi.state import rows as RW

HOST, OTHER = "10.0.0.5", "10.9.9.9"
KEPT = "/workspace/pipelines/app-inputs-10-0-0-5-20261224T101500Z-01234567/scripts"
KEY = "AKIA" + "QWERTYUIOPASDFGH"


def found(kind: object, name: str, severity: object = "high", **more: object) -> str:
    """A line of `jsluice secrets`, its value and the object around it left in."""
    return json.dumps({"kind": kind, "data": {"key": KEY, "secret": "hunter2"}, "filename": name, "severity": severity,
                       "context": {"password": "hunter2"}, **more}, separators=(",", ":"))


@pytest.mark.security
@pytest.mark.parametrize("type_", ["client", "lab"], ids=["gated", "not-gated"])
def test_c1_a_secret_a_script_holds_is_recorded_as_its_kind_and_the_file_it_stands_in(tmp_path, monkeypatch, type_):
    """C1: the map takes the kind, severity and kept script of each kind of secret in a host's script, and no value,
    on every engagement."""
    w = Worker(tmp_path, monkeypatch, "scout", type_=type_, mode="supervised" if type_ == "client" else "ctf")
    lines = [found("AWSAccessKey", f"{KEPT}/{HOST}/1.js"), found("AWSAccessKey", f"{KEPT}/{HOST}/1.js"),
             found("gcpKey", f"{KEPT}/{HOST}_8443/12.js", "low"), found("a kind of\nits own", f"{KEPT}/{HOST}/2.js"),
             found("gcpKey", f"{KEPT}/{HOST}/3.js", "critical"), found("gcpKey", f"{KEPT}/{HOST}/../x.js"),
             found("gcpKey", f"{KEPT}/{HOST}/note hunter2/4.js"), found(["x"], f"{KEPT}/{HOST}/5.js"), "[1]", "{", ""]
    (w.ws / "jsluice.txt").write_text("\n".join(lines))
    said = w.call("exec", command="cp jsluice.txt recon/jsluice-secrets.json")
    assert said.splitlines()[-1] == "ingested: jsluice-secrets 1 host 2 facts"
    [host] = RW.hosts(w.st.map)
    assert host["host"] == HOST and host["tags"] == ["leaked-secret-unverified"]
    assert [(f["what"], f["value"], f["method"]) for f in host["facts"]] == [
        ("leaked-secret", f"unverified AWSAccessKey (high): {KEPT}/{HOST}/1.js", "jsluice"),
        ("leaked-secret", f"unverified gcpKey (low): {KEPT}/{HOST}_8443/12.js", "jsluice")]
    everything = json.dumps(w.st.log.events())
    assert KEY not in everything and "hunter2" not in everything


def test_a_file_of_many_secrets_records_a_bounded_number_a_host():
    text = "\n".join(found("AWSAccessKey", f"{KEPT}/{host}/{n}.js") for host in (HOST, OTHER) for n in range(200))
    assert [(e["host"], len(e["facts"])) for e in ingest(text, "jsluice-secrets")] == [(HOST, 50), (OTHER, 50)]
