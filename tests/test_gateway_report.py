"""The gateway's record as the operator reads it (docs/architecture/operator.md, "The gateway's record"): the
report, the rows to commit, and the journal's line at a run's end."""
import json
from datetime import UTC, datetime

import pytest
from fixtures.commands import operator_ctx
from fixtures.coordinator import FakeRuntime, _clean_handler, lab, run_coordinator
from fixtures.engyaml import scoped
from fixtures.frozen import frozen_cfg
from fixtures.gateway_record import SEED, T0, contact, ran, request, wrote
from fixtures.ledger_seed import each_line, journal_of

from magi.clock import utc_stamp
from magi.commands import audit as AU
from magi.commands.core import CommandError, execute
from magi.commands.ops import _since
from magi.engagement.loader import sync_ledger
from magi.exec import gateway as G
from magi.exec import gateway_report as GR
from magi.state import EventStore


@pytest.fixture
def d(tmp_path):
    (home := tmp_path / "clients").mkdir()
    d = scoped(home, [("domain", SEED)], type_="client", out=[("host", "pay.partner.example.net")])
    with EventStore(d) as store:
        sync_ledger(d, store, cfg=frozen_cfg())
    return d


def report(d, since=0.0) -> list[str]:
    with EventStore(d) as s:
        return GR.report(s, since, T0 + 3600).split("\n")


def rows(d, *installs) -> list[str]:
    with EventStore(d) as s:
        return GR.rows(s, frozen_cfg(), installs, 0.0, T0 + 3600).split("\n")


# ---------------------------------------------------------------- whether the record is whole

def test_a_record_that_is_not_whole_opens_the_report_with_what_it_lacks(d):
    wrote(d, contact(1))
    assert report(d)[0] == "would refuse, not in scope"
    wrote(d, contact(1), state={"record": {"complete": False, "since": T0 + 60, "missed": 40211}, "names": {"count": 9, "capped": True}})
    said = report(d)
    assert each_line(said[:3], ("09:01:00", "40211 contacts"), ("names",), ("would refuse, not in scope",))
    assert rows(d)[0] == report(d)[0]
    (d / "gateway/out/state.json").unlink()
    assert report(d)[0] not in ("would refuse, not in scope", said[0])


def test_a_log_whose_oldest_file_is_there_may_have_lost_what_came_before_it(d):
    wrote(d, contact(50), web=[request(50)])
    (d / "gateway/out/web.log.3").write_text(json.dumps(request(5)) + "\n")
    assert report(d)[0] == "would refuse, not in scope"
    (d / "gateway/out/web.log.4").write_text(json.dumps(request(2)) + "\n")
    assert "before 09:00:02" in report(d)[0]
    assert report(d, since=T0 + 3)[0] == "would refuse, not in scope"


def test_with_a_vpn_the_report_says_which_domains_are_asked_at_the_clients_server(d):
    wrote(d, contact(1))
    (d / "gateway/in").mkdir()
    for inside, both in (([], []), (["*.corp.acme.com", "*.acme.lan"], ["*.acme.com"])):
        (d / "gateway/in/rules.json").write_text(json.dumps({"resolvers": ["1.1.1.1"], "inside": [*G.ALWAYS_INSIDE, *inside], "both": both}))
        line, heading = report(d)[:2]
        alone, first, _ = line.split(";")
        assert heading == "would refuse, not in scope" and "arpa" not in line
        assert all((x[2:] in alone) == bool(inside) for x in ("*.corp.acme.com", "*.acme.lan")) and first.endswith(" acme.com") == bool(both)


# ---------------------------------------------------------------- the web log's reader

def test_the_web_log_is_read_through_its_rotated_files_and_past_a_torn_line(d):
    wrote(d, web=[request(30), request(29), request(40)])
    with (d / "gateway/out/web.log").open("a") as fh:
        fh.write('{"id":"1767')
    (d / "gateway/out/web.log.1").write_text("".join(json.dumps(request(t)) + "\n" for t in (10, 20)))
    assert [w["t"] - T0 for w in G.web(d, 0, T0 + 99)] == [40, 29, 30, 20, 10]
    assert [w["t"] - T0 for w in G.web(d, T0 + 20, T0 + 30)] == [29, 30, 20]


# ---------------------------------------------------------------- the list

def test_the_contacts_with_one_destination_are_one_entry(d):
    wrote(d, contact(1, names=["x.example.net"]), contact(5, "192.0.2.11", verdict="open", reason=""),
          contact(7, "192.0.2.9", 22, verdict="refused", reason="excluded"), contact(9, "192.0.2.10", 22), contact(40, names=["y.example.net"]))
    assert report(d) == [
        "refused, excluded",
        f"  192.0.2.9 tcp 22   1 contact 09:00:07   {GR.NO_JOB}",
        "would refuse, not in scope",
        f"  192.0.2.9 tcp 8443 (x.example.net, y.example.net)   2 contacts 09:00:01 to 09:00:40   {GR.NO_JOB}",
        f"  192.0.2.10 tcp 22                                   1 contact 09:00:09                {GR.NO_JOB}"]
    assert [x.split()[0] for x in report(d, since=T0 + 9)[1:]] == ["192.0.2.10", "192.0.2.9"]


def test_ten_ports_are_shown_and_the_rest_counted(d):
    wrote(d, *(contact(p, port=p) for p in range(1, 12)))
    assert "tcp 1, 2, 3, 4, 5, 6, 7, 8, 9, 10 and 1 more  " in report(d)[1]


def test_the_destinations_past_the_most_a_reason_lists_are_counted(d, monkeypatch):
    monkeypatch.setattr(GR, "LISTED", 2)
    wrote(d, *(contact(n, f"192.0.2.{n}") for n in range(1, 6)), contact(9, "192.0.2.9", reason="excluded"))
    said = report(d)
    assert [x.split()[0] for x in said if x.startswith("  ")] == ["192.0.2.9", "192.0.2.1", "192.0.2.2", "and"]
    assert "and 3 more" in said[-1] and "gateway/out/" in said[-1]


def test_a_contact_names_the_jobs_whose_span_holds_it(d):
    ran(d, "j-41", 0, 10)
    ran(d, "j-44", 20, 40, "katana -u https://example.com")
    ran(d, "j-45", 30, 50, "sh asks.sh", pipeline="ext-archive")
    wrote(d, contact(5, "192.0.2.1"), contact(15, "192.0.2.2"), contact(25, "192.0.2.3"), contact(35, "192.0.2.4"))
    by = [line.split("   ")[-1] for line in report(d)[1:]]
    assert by == ["job j-41: nmap -p8443 x.example.net", GR.NO_JOB, "job j-44: katana -u https://example.com",
                  "one of: j-44 katana -u https://example.com, j-45 pipeline ext-archive: sh asks.sh"]


def test_a_job_nobody_saw_end_may_have_sent_what_came_after(d):
    ran(d, "j-41", 0, None, "nmap x")
    wrote(d, contact(3000))
    assert "job j-41: nmap x (" in report(d)[1]


def test_the_web_logs_refusals_the_inward_contacts_and_the_gateways_failures_each_have_their_place(d):
    wrote(d, contact(3, "172.30.0.2", 4445, way="in", reason="inward, not booked"),
          web=[request(1, path="/checkout/pay", how="bump", verdict="would refuse", reason="forbidden path", status=200),
               request(2, path="/checkout/card?", how="bump", verdict="would refuse", reason="forbidden path", status=200),
               request(4, "cdn.tracker.example", verdict="would refuse", reason="name not admitted"),
               request(5, "api.example.com", "/v1", how="bump", status=503), request(6, "a.example.com", "/", how="plain", status=502),
               request(7, "b.example.com", "/", how="bump", status=200)])
    assert report(d) == [
        "would refuse, forbidden path",
        f"  shop.example.com 443 /checkout/card?, /checkout/pay   2 contacts 09:00:01 to 09:00:02   {GR.NO_JOB}",
        "would refuse, name not admitted",
        f"  cdn.tracker.example 443   1 contact 09:00:04   {GR.NO_JOB}",
        "would refuse, inward, not booked",
        "  172.30.0.2 tcp 4445   1 contact 09:00:03",
        GR.FAILED,
        f"  api.example.com 443 /v1   1 contact 09:00:05   {GR.NO_JOB}"]


def test_a_path_is_shown_as_it_was_sent_on_a_type_that_gates_secrets(d):
    path = "/reset/" + "AKIA" + "IOSFODNN7EXAMPLE" + "/go"
    wrote(d, web=[request(1, path=path, how="bump", verdict="would refuse", reason="forbidden path")])
    [shown] = [x for x in report(d) if "shop.example.com" in x]
    assert path in shown


def test_a_name_that_holds_an_escape_moves_no_terminal(d):
    wrote(d, contact(1, names=["x\x1b[2J.example.net"]))
    assert report(d)[1].isprintable() and "x\ufffd[2J.example.net" in report(d)[1]


# ---------------------------------------------------------------- the rows

def test_a_run_and_an_install_give_the_names_nobody_listed_under_their_files(d):
    ran(d, "j-1", 0, 10, pipeline="ext-archive")
    ran(d, "j-2", 100, 110)
    wrote(d, contact(5, names=["Index.Archive.example.net", "www.example.com"]), contact(6, names=["pay.partner.example.net"], reason="excluded"),
          contact(7, names=["nvd.nist.gov"], reason="no rules"), contact(8, names=["bad name\n.example.net"]), contact(9, "192.0.2.77"),
          contact(105, names=["worker.example.net"]), contact(205, names=["mirror.example.net"]),
          web=[request(6, "cdn.archive.example.net", verdict="refused", reason="name not admitted"), request(7, "open.example.net")])
    assert rows(d, GR.install(T0 + 210, 9.5, "jq")) == [
        "content/pipelines/ext-archive.yaml, under `reaches`", "  - cdn.archive.example.net", "  - index.archive.example.net",
        "harness.default.yaml, under `pods.egress_extras.package_mirrors`", "  - mirror.example.net"]


def test_a_name_two_overlapping_runs_may_have_asked_is_under_both_until_one_asked_it_alone(d):
    ran(d, "j-1", 0, 20, "a", pipeline="ext-archive")
    ran(d, "j-2", 10, 30, "b", pipeline="ext-passive")
    wrote(d, contact(15, names=["both.example.net"]))
    doubt = "    # one of: j-1 pipeline ext-archive: a, j-2 pipeline ext-passive: b"
    assert rows(d) == ["content/pipelines/ext-archive.yaml, under `reaches`", f"  - both.example.net{doubt}",
                       "content/pipelines/ext-passive.yaml, under `reaches`", f"  - both.example.net{doubt}"]
    wrote(d, contact(5, names=["both.example.net"]), contact(15, names=["both.example.net"]))
    assert rows(d)[:2] == ["content/pipelines/ext-archive.yaml, under `reaches`", "  - both.example.net"]
    assert rows(d)[3].endswith(doubt)


# ---------------------------------------------------------------- the command

def test_the_command_reads_the_installs_of_this_engagement_from_the_audit_trail(d):
    root, now = d.parents[1], datetime.now(UTC).timestamp()
    wrote(d, contact(now - T0 - 2, names=["mirror.example.net"]))

    def given(**args) -> str:
        with EventStore(d) as s:
            ctx = operator_ctx(d, s)
            ctx.root, ctx.cfg = root, frozen_cfg
            return execute(ctx, "gateway-report", args)

    def installed(ref: str) -> None:
        AU.install_audit(root, method="POST", path="/pod/install", engagement=ref, client="t", ua="t")(
            "ok", "exegol-e: exit 0", 200, packages=["jq"], code=0, seconds=30.0, timed_out=False)
    installed("clients/other")
    assert "no row to add" in given(rows=True)
    installed("clients/e")
    assert given(rows=True).endswith("package_mirrors`\n  - mirror.example.net")
    assert "192.0.2.9" in given() and "192.0.2.9" not in given(since=utc_stamp(now + 60))
    with pytest.raises(CommandError, match="--since takes"):
        given(since="nine")


def test_a_clock_time_is_the_last_one_before_now():
    now = datetime(2026, 1, 10, 9, 30, tzinfo=UTC)
    assert _since("09:00", now) == T0 and _since("10:00", now) == T0 - 23 * 3600
    assert _since("2026-01-10T09:00:00Z", now) == T0 and _since("11:00+02:00", now) == T0 and _since("", now) == 0


# ---------------------------------------------------------------- the journal's line

@pytest.mark.parametrize("gateway", ["record", None])
def test_a_run_ends_with_one_line_on_what_the_gateway_listed(tmp_path, gateway):
    d = lab(tmp_path, pod={"gateway": gateway} if gateway else None)
    began = int(datetime.now(UTC).timestamp())
    later = began + 600 - T0
    wrote(d, contact(-60), contact(later), contact(later, "192.0.2.10", verdict="refused"), contact(later, verdict="open", reason=""),
          web=[request(later, verdict="would refuse", reason="name not admitted"), request(later, how="bump", status=502)])
    run_coordinator(d, FakeRuntime(_clean_handler))
    said = [e["text"] for e in journal_of(d, "run") if "gateway" in e["text"]]
    if gateway is None:
        assert said == []
        return
    [line] = said
    assert all(x in line for x in ("3 contacts", "1 refused", "`magi gateway report --since "))
    since = datetime.fromisoformat(line.rpartition(" ")[2].strip("`"))
    with EventStore(d) as s:
        [start] = s.log.events(kinds=("run.start",))
        kinds = [e["kind"] for e in s.log.events(kinds=("journal", "run.end"))]
    assert began <= since.timestamp() and since <= datetime.fromisoformat(start["ts"])
    assert kinds[-1] == "run.end"
