"""Binding health: the conform record a runner keeps, the per-binding reading a binding pick and the Runners page use,
the runner aggregate of `magi runtime versions`, the skip rule, and the cool-downs and model data kept beside it."""
import json
from types import SimpleNamespace

import pytest
from docker.errors import APIError
from fixtures.fake_docker import Client, MemoryRunner, docker_from_env, stack
from fixtures.frozen import frozen_cfg, frozen_harness_in
from typer.testing import CliRunner

from magi.cli.main import app
from magi.coordinator import policy as P
from magi.coordinator.capacity import Capacity
from magi.runtime import health as H
from magi.web import viewmodels as VM

UPDATED = "2026-10-05T00:00:00.000000+00:00"
BEFORE, AFTER = "2026-10-04T00:00:00.000000+00:00", "2026-10-06T00:00:00.000000+00:00"
RECORDS = {
    "ok": {"ts": AFTER, "ok": True},
    "stale": {"ts": BEFORE, "ok": True},
    "once": {"ts": AFTER, "ok": False, "fails": 1},
    "legacy": {"ts": AFTER, "ok": False},                      # written before `fails` was kept: one failure
    "repeat": {"ts": AFTER, "ok": False, "fails": 2},
    "acked": {"ts": AFTER, "ok": False, "fails": 1, "acked": AFTER},
    "many": {"ts": AFTER, "ok": False, "fails": 7},
}
BINDING_HEALTH = {"ok": "ok", "stale": "stale", "once": "failed once", "legacy": "failed once", "repeat": "failed",
                  "acked": "failed", "many": "failed"}        # `absent`: no record, no entry


def holding(state: dict | None, **kw) -> MemoryRunner:
    """A running runner whose update/conform record is `state` (none: no record file)."""
    return MemoryRunner(files=None if state is None else {H.RUNNER_STATE: json.dumps(state).encode()}, **kw)


def runner_state(**records) -> dict:
    return {"updated": {"ts": UPDATED, "component": "pi", "version": "1.1.1"}, "conform": dict(records)}


def cfg_of(bindings: list[str], runner: str = "pi") -> dict:
    return {"runtime": {"runners": {runner: {"container": f"magi-runner-{runner}"}}},
            "bindings": {b: {"runner": runner, "model": f"m-{b}"} for b in bindings}}


def test_which_runner_serves_a_binding_and_which_bindings_a_runner_serves_have_one_reading():
    cfg = {"runtime": {"runners": {"pi": {}, "gone": {}}},
           "bindings": {"a": {"runner": "pi"}, "b": {"runner": "gone"}, "c": {"runner": "pi"}, "d": {"runner": "nowhere"},
                        "e": {}, "f": None, "g": {"runner": ""}}}
    assert [H.runner_of(cfg, b) for b in ("a", "b", "c", "d", "e", "f", "g", "missing")] == [
        "pi", "gone", "pi", "nowhere", None, None, None, None]
    assert H.bindings_by_runner(cfg) == {"pi": ["a", "c"], "gone": ["b"], "nowhere": ["d"]}      # binding order
    assert H.bindings_by_runner(cfg, cfg["runtime"]["runners"]) == {"pi": ["a", "c"], "gone": ["b"]}   # configured runners only
    assert H.bindings_by_runner(cfg, ["nowhere"]) == {"nowhere": ["d"]} and H.bindings_by_runner(cfg, []) == {}
    assert H.runner_of({}, "a") is None and H.bindings_by_runner({}) == {}


def test_the_per_binding_projection_of_every_record_kind():
    names = [*RECORDS, "absent"]
    cfg = cfg_of(names)
    client = Client({"magi-runner-pi": holding(runner_state(**RECORDS))})
    assert H.read_runners(client, cfg) == BINDING_HEALTH
    assert set(BINDING_HEALTH.values()) <= {str(h) for h in H.Health} and set(H.HELP) == set(H.Health)


def test_without_an_update_record_a_pass_is_ok_not_stale():
    cfg = cfg_of(["old"])
    client = Client({"magi-runner-pi": holding({"conform": {"old": {"ts": BEFORE, "ok": True}}})})
    assert H.read_runners(client, cfg) == {"old": "ok"}


def test_an_absent_or_stopped_runner_projects_nothing():
    """A stopped runner's record cannot be told from none."""
    cfg = {"runtime": {"runners": {"pi": {"container": "magi-runner-pi"}, "gone": {"container": "magi-runner-gone"},
                                   "bare": {}}},
           "bindings": {"opus": {"runner": "pi"}, "glm": {"runner": "gone"}, "ds": {"runner": "bare"},
                        "orphan": {"runner": "nowhere"}}}
    assert H.read_runners(None, cfg) == {}
    assert H.read_runners(Client({"magi-runner-pi": holding(None)}), cfg) == {}    # no record file
    assert H.read_runners(Client({}), cfg) == {}                                    # no container
    stopped = holding(runner_state(opus=RECORDS["repeat"]), status="exited")
    assert H.read_runners(Client({"magi-runner-pi": stopped}), cfg) == {}


@pytest.mark.parametrize("box, cause", [
    (lambda: MemoryRunner(files={H.RUNNER_STATE: b"not json"}), "the record holds no JSON ("),
    (lambda: MemoryRunner(files={H.RUNNER_STATE: b"[]"}), "the record holds no JSON object (a list)"),
    (lambda: MemoryRunner(lambda argv, _user: (1, b"cat: Input/output error") if argv[0] == "cat" else None,
                          files={H.RUNNER_STATE: b"{}"}),
     "cat exited 1: cat: Input/output error"),
    (lambda: holding({"conform": "damaged"}), "the record is malformed: its conform field is no JSON object"),
    (lambda: holding({"conform": {"glm": "damaged"}}),
     "the record is malformed: its conform record of glm is not {ts, ok, fails, acked}"),
    (lambda: holding({"conform": {"glm": {"ts": AFTER, "ok": "no"}}}),
     "the record is malformed: its conform record of glm is not {ts, ok, fails, acked}"),
    (lambda: holding({"updated": "yesterday"}), "the record is malformed: its updated field is not "),
    (lambda: holding({"cooling": ["mistral"]}), "the record is malformed: its cooling field is no JSON object"),
], ids=["no-json", "no-object", "cat-fails", "conform-no-object", "record-no-object", "ok-no-bool", "updated",
        "cooling"])
def test_a_runner_record_that_cannot_be_read_takes_each_of_its_bindings_out_as_a_failed_one(box, cause):
    """An unreadable record is never `not run`: selection skips its bindings as `failed` ones and shows the cause."""
    cfg = frozen_cfg()
    client = Client({"magi-runner-pi": box()})
    recs = H.read_runners(client, cfg)
    assert dict(recs) == dict.fromkeys(cfg["bindings"], "unreadable") and recs.unreadable["pi"].startswith(cause)
    assert all(P.conform_skips(cfg, "handler", b, H.unfit(recs)) for b in P.pick_order(cfg, "handler", stuck=True))
    logged: list[str] = []
    cap = Capacity(cfg, logged.append, read_conform=lambda: H.read_for_selection(client, cfg))
    cap.load_conform()
    assert cap.pick("handler") is None and cap.pick("handler", stuck=True) is None
    assert f"  conform unreadable: {cfg['roles']['handler']['binding']} (skipped: {recs.unreadable['pi']})" in logged
    assert H.runner_conform(client, cfg, "pi", cfg["runtime"]["runners"]["pi"]) == f"unreadable: {recs.unreadable['pi']}"
    assert {r["conform"] for r in VM.binding_conform(cfg, client)} == {"unreadable"}


def test_a_read_the_runner_does_not_answer_keeps_the_last_records_and_never_starts_one_afresh():
    """A failed exec says nothing of the record: the last read stands and a full conform run writes nothing."""
    cfg = frozen_cfg()
    healthy = runner_state(**dict.fromkeys(cfg["bindings"], RECORDS["ok"]))
    box = holding(healthy)
    client = Client({"magi-runner-pi": box})
    logged: list[str] = []
    cap = Capacity(cfg, logged.append, read_conform=lambda: H.read_for_selection(client, cfg))
    cap.load_conform()
    picked = cap.pick("handler")
    assert picked is not None

    def unanswered(argv, _user):
        if argv[0] == "cat":
            raise APIError("Read timed out")
    box.answer = unanswered
    cap.load_conform()
    assert cap.pick("handler") == picked and not any("conform unreadable" in m for m in logged)
    assert any("conform records not read" in m and "APIError" in m for m in logged)
    assert H.read_runners(client, cfg).unreadable["pi"].startswith("the exec failed (APIError")
    (line,) = H.record_conform(client, cfg, [SimpleNamespace(binding=b, ok=False) for b in cfg["bindings"]])
    assert "the runner did not answer its read" in line
    assert box.files[H.RUNNER_STATE] == json.dumps(healthy).encode()


def test_a_write_that_lands_between_another_writes_read_and_swap_loses_neither_change():
    """The swap finds the record changed and the write makes its change again; after 5 tries it gives up and says
    so."""
    cfg = cfg_of(["opus", "sonnet"])
    box = holding(runner_state(opus=RECORDS["ok"]))
    client = Client({"magi-runner-pi": box})
    other = {**runner_state(opus=RECORDS["ok"]), "updated": {"ts": AFTER, "component": "pi", "version": "1.2.0"}}
    raced: list[bool] = []

    def race(argv, _user):
        if argv[0] == "flock" and not raced:
            raced.append(True)
            box.files[H.RUNNER_STATE] = json.dumps(other).encode()
    box.answer = race
    assert H.record_conform(client, cfg, [SimpleNamespace(binding="sonnet", ok=True)]) == []
    final = json.loads(box.files[H.RUNNER_STATE])
    assert final["updated"]["version"] == "1.2.0" and set(final["conform"]) == {"opus", "sonnet"}
    assert [argv[0] for argv, _ in box.execs].count("flock") == 2 and not [f for f in box.files if f.endswith(".new")]

    def churn(argv, _user):
        if argv[0] == "flock":
            box.files[H.RUNNER_STATE] = json.dumps({**other, "updated": {**other["updated"], "ts": f"{len(box.execs)}"}}).encode()
    box.answer = churn
    (line,) = H.record_conform(client, cfg, [SimpleNamespace(binding="opus", ok=False)])
    assert line.startswith("pi: conform record not written: ")
    assert json.loads(box.files[H.RUNNER_STATE])["conform"]["opus"]["ok"] is True


@pytest.mark.parametrize("held, cause", [(b"not json", "the record holds no JSON ("),
                                         (b'{"conform": "damaged"}', "the record is malformed: its conform field")],
                         ids=["no-json", "malformed"])
def test_only_a_conform_run_of_every_binding_on_the_runner_writes_over_a_record_that_cannot_be_read(held, cause):
    cfg = cfg_of(["opus", "sonnet"])
    box = MemoryRunner(files={H.RUNNER_STATE: held})
    client = Client({"magi-runner-pi": box})

    def run(**ok):
        return H.record_conform(client, cfg, [SimpleNamespace(binding=b, ok=v) for b, v in ok.items()])

    (line,) = run(opus=True)
    assert line.startswith("pi: conform record unreadable") and cause in line
    assert len(H.record_conform(client, cfg, [H.ProbeResult("opus", True), H.ProbeResult("sonnet", True)])) == 1
    acked, problems = H.ack_conform(client, cfg, ["opus"])
    assert acked == [] and cause in problems[0]
    with pytest.raises(H.RecordUnreadable):
        H.mark_updated(box, "pi", "1.2.0")
    assert box.files[H.RUNNER_STATE] == held and H.read_runners(client, cfg) == dict.fromkeys(cfg["bindings"], "unreadable")
    assert run(opus=True, sonnet=False) == []
    assert H.read_runners(client, cfg) == {"opus": "ok", "sonnet": "failed once"}


def test_runtime_check_names_why_a_runners_conform_record_cannot_be_read(tmp_path, monkeypatch):
    frozen_harness_in(tmp_path)
    monkeypatch.setenv("MAGI_HARNESS_YAML", str(tmp_path / "harness.yaml"))
    docker_from_env(monkeypatch, stack(MemoryRunner(files={H.RUNNER_STATE: b"not json"})))
    res = CliRunner().invoke(app, ["runtime", "check"])
    assert res.exit_code == 0 and "conform record unreadable" in res.output, res.output


@pytest.mark.parametrize("kinds, status", [
    (["ok", "ok"], "ok"),
    (["ok", "stale"], "not run since update"),
    (["ok", "absent"], "not run since update"),                    # a missing record predates the update too
    (["ok", "once"], "failed: once"),
    (["once", "repeat", "ok"], "failed: once, repeat"),
    (["acked"], "failed: acked"),                                   # the aggregate does not read the ack
    (["legacy"], "failed: legacy"),
])
def test_the_runner_aggregate_of_a_runner_with_an_update_record(kinds, status):
    state = runner_state(**{k: RECORDS[k] for k in kinds if k != "absent"})
    assert H.runner_status(state, kinds) == status


@pytest.mark.parametrize("state, bindings, status", [
    ({"conform": {"a": RECORDS["ok"], "b": RECORDS["stale"]}}, ["a", "b"], "ok"),    # no update record: a pass is ok
    ({"conform": {"a": RECORDS["ok"], "b": RECORDS["stale"]}}, ["a", "missing"], "not run"),
    ({}, ["a"], "not run"),
    (runner_state(), [], None),                                                         # no bindings
])
def test_the_runner_aggregate_without_an_update_record_and_without_bindings(state, bindings, status):
    assert H.runner_status(state, bindings) == status


def test_the_runner_aggregate_of_an_unreachable_runner_is_none():
    cfg = cfg_of(["opus"])
    assert H.runner_conform(Client({}), cfg, "pi", cfg["runtime"]["runners"]["pi"]) is None
    stopped = holding(runner_state(opus=RECORDS["ok"]), status="exited")
    assert H.runner_conform(Client({"magi-runner-pi": stopped}), cfg, "pi", cfg["runtime"]["runners"]["pi"]) is None


@pytest.mark.parametrize("health, primary, fallback", [
    (None, False, False),                        # never conformed: used
    ("ok", False, False),
    ("stale", False, False),
    ("not run", False, False),
    ("failed once", False, True),                # one flaky run does not take out a role's primary
    ("failed", True, True),
])
def test_the_skip_rule_for_a_roles_primary_and_for_its_other_bindings(health, primary, fallback):
    cfg = frozen_cfg()
    first = cfg["roles"]["handler"]["binding"]
    other = next(b for b in cfg["roles"]["handler"]["fallback"] if b != first)
    unfit = {b: health for b in (first, other) if health}
    assert P.conform_skips(cfg, "handler", first, unfit) is primary
    assert P.conform_skips(cfg, "handler", other, unfit) is fallback


def test_capacity_reads_unfit_and_unchecked_from_the_projection():
    cfg = frozen_cfg()
    cap = Capacity(cfg, lambda m: None, read_conform=lambda: {"glm": "failed", "opus": "failed once", "sonnet": "stale",
                                                               "mythos": "ok"})
    cap.load_conform()
    assert dict(cap.unfit()) == {"glm": "failed", "opus": "failed once"}
    roled = P.role_bindings(cfg)
    assert cap.unchecked() == sorted(b for b in roled if b not in ("glm", "opus", "mythos"))
    assert "sonnet" in cap.unchecked()


def test_the_runners_page_rows_name_every_binding_with_its_health(monkeypatch):
    cfg = cfg_of(["b", "a", "c"])
    client = Client({"magi-runner-pi": holding(runner_state(a=RECORDS["ok"], b=RECORDS["repeat"]))})
    assert VM.binding_conform(cfg, client) == [
        {"name": "a", "runner": "pi", "model": "m-a", "conform": "ok", "why": ""},
        {"name": "b", "runner": "pi", "model": "m-b", "conform": "failed", "why": ""},
        {"name": "c", "runner": "pi", "model": "m-c", "conform": "not run", "why": ""}]
    assert {r["conform"] for r in VM.binding_conform(cfg, None)} == {"not run"}


def test_failures_count_up_an_ack_marks_the_failed_record_and_a_pass_replaces_it():
    box = MemoryRunner()
    client, cfg = Client({"magi-runner-pi": box}), cfg_of(["opus", "sonnet"])

    def run(**ok):
        return H.record_conform(client, cfg, [SimpleNamespace(binding=b, ok=v) for b, v in ok.items()])

    def record():
        return json.loads(box.files[H.RUNNER_STATE])["conform"]

    assert run(opus=False, sonnet=False) == [] and run(opus=False) == []
    assert record()["opus"]["fails"] == 2 and record()["sonnet"]["fails"] == 1
    assert set(record()["opus"]) == {"ts", "ok", "fails"} and H.read_runners(client, cfg).failed["opus"][1] == 2
    assert H.read_runners(client, cfg) == {"opus": "failed", "sonnet": "failed once"}
    acked, refused = H.ack_conform(client, cfg, ["sonnet", "nope"])
    assert acked == ["sonnet"] and [r.split(":")[0] for r in refused] == ["nope"]     # an unknown name is refused, by name
    assert "acked" in record()["sonnet"] and H.read_runners(client, cfg)["sonnet"] == "failed"
    run(sonnet=False)                                                              # a new failure replaces the ack
    assert "acked" not in record()["sonnet"] and record()["sonnet"]["fails"] == 2
    assert H.ack_conform(client, cfg, ["sonnet", "opus"])[0] == ["sonnet", "opus"]
    run(sonnet=True)
    assert set(record()["sonnet"]) == {"ts", "ok"} and H.read_runners(client, cfg)["sonnet"] == "ok"
    assert "sonnet" not in H.read_runners(client, cfg).failed                     # a pass leaves no failure count
    assert record()["opus"]["fails"] == 2 and H.read_runners(client, cfg)["opus"] == "failed"   # the other's run is kept
    acked, refused = H.ack_conform(client, cfg, ["sonnet"])
    assert acked == [] and [r.split(":")[0] for r in refused] == ["sonnet"]            # nothing failed to acknowledge


def test_clock_precise_stamps_are_fixed_width_and_sort_as_time():
    """The runner record compares its timestamps as text: the precise stamp keeps one width and microseconds, so a
    record written after an update in the same second still sorts after it."""
    from datetime import UTC, datetime

    from magi.clock import utc_precise
    a = utc_precise(datetime(2026, 10, 12, 8, 30, 0, 5, tzinfo=UTC))
    b = utc_precise(datetime(2026, 10, 12, 8, 30, 0, 120000, tzinfo=UTC))
    c = utc_precise(datetime(2026, 10, 12, 8, 30, 1, tzinfo=UTC))
    assert (a, b, c) == ("2026-10-12T08:30:00.000005+00:00", "2026-10-12T08:30:00.120000+00:00",
                         "2026-10-12T08:30:01.000000+00:00")
    assert a < b < c and len({len(a), len(b), len(c)}) == 1
    assert utc_precise(1791793800.5) == "2026-10-12T08:30:00.500000+00:00"


def _writable_runner(name: str = "magi-runner-pi") -> tuple[Client, MemoryRunner]:
    """A client of one runner whose record is written by archive PUT and read back by `cat`."""
    box = MemoryRunner()
    return Client({name: box}), box


def _capacity_over(client, cfg, *, save: bool = False, log=lambda m: None) -> Capacity:
    """A `Capacity` over `cfg` that has read the conform record of the runners `client` serves, logging to `log`; with
    `save` it also saves its cool-downs to them."""
    cap = Capacity(cfg, log, read_conform=lambda: H.read_runners(client, cfg),
                   save_cooling=(lambda items: H.record_cooling(client, cfg, items)) if save else None)
    cap.load_conform()
    return cap


def test_a_providers_cool_down_crosses_processes_through_the_runner_record_and_ends_when_cleared():
    import asyncio
    import time

    from magi.runtime.ending import Ending
    cfg = frozen_cfg()
    client, box = _writable_runner(cfg["runtime"]["runners"]["pi"]["container"])
    a = _capacity_over(client, cfg, save=True)
    cool = a.provider_failed("glm", Ending.BILLING, "402 API budget exhausted")
    mistral = {n for n, bd in cfg["bindings"].items() if bd["model"].startswith("mistral/")}
    assert cool is not None and cool.provider == "mistral" and a.avoid() == mistral
    asyncio.run(a.flush())
    rec = json.loads(box.files[H.RUNNER_STATE])["cooling"]["mistral"]
    assert rec["cause"] == "billing" and "402" in rec["note"]
    b = _capacity_over(client, cfg)
    gen = b.pick("generator")                                                  # past mistral-large and glm
    assert b.avoid() == mistral and gen is not None and gen.name == "opus"
    assert abs(b.cooling["mistral"].until - cool.until) < 1                    # read from the record, its end kept
    assert [c.provider for c in H.read_runners(client, cfg).active(time.time())] == ["mistral"]
    assert H.clear_cooling(client, cfg, ["mistral", "anthropic"]) == (["mistral"], [])
    b.load_conform()
    assert b.avoid() == set()
    assert H.read_runners(client, cfg).active(time.time()) == [] and H.read_runners(None, cfg).cooling is None


def test_a_models_cool_down_is_recorded_under_its_model_and_an_entry_under_a_provider_covers_the_provider():
    """Only a provider declared `rate_limit: model` cools one model. A provider's entry covers all its bindings, and
    clearing the provider also ends its models' cool-downs."""
    import asyncio
    import time

    from magi.clock import utc_precise
    from magi.runtime.ending import Ending
    model = "opencode-go/deepseek-v4.1-flash"
    cfg = frozen_cfg()
    cfg["runtime"]["providers"] = {"opencode-go": {"rate_limit": "model"}}
    client, box = _writable_runner(cfg["runtime"]["runners"]["pi"]["container"])
    a = _capacity_over(client, cfg, save=True)
    cool = a.provider_failed("ds-go", Ending.RATE_LIMITED, "429 rate limit reached; retry-after: 18000")
    asyncio.run(a.flush())
    assert cool is not None and list(json.loads(box.files[H.RUNNER_STATE])["cooling"]) == [model]
    b = _capacity_over(client, cfg)
    scout = b.pick("scout")                                                    # ds-flash is the model's other binding
    assert b.avoid() == {"ds-flash", "ds-go"} and scout is not None and (scout.name, scout.cooling) == ("glm", False)
    assert abs(b.cooling[model].until - cool.until) < 1
    (row,) = VM.provider_cooling(cfg, client)
    assert (row["key"], row["provider"], row["model"], row["bindings"]) == (model, "opencode-go", model, ["ds-flash", "ds-go"])

    state = json.loads(box.files[H.RUNNER_STATE])
    state["cooling"]["opencode-go"] = {"cause": "rate_limit", "until": utc_precise(time.time() + 600),
                                       "since": utc_precise(), "note": "429 Too Many Requests"}
    box.files[H.RUNNER_STATE] = json.dumps(state).encode()
    b.load_conform()
    assert b.avoid() == {"ds-flash", "ds-go", "glm-oc"}
    assert (b.cooling["opencode-go"].model, b.cooling["opencode-go"].cause) == ("", "rate_limit")
    assert [(r["key"], r["model"], r["bindings"]) for r in VM.provider_cooling(cfg, client)] == [
        ("opencode-go", "", ["ds-flash", "ds-go", "glm-oc"]), (model, model, ["ds-flash", "ds-go"])]
    assert H.clear_cooling(client, cfg, [model, "mistral"]) == ([model], [])
    b.load_conform()
    assert b.avoid() == {"ds-flash", "ds-go", "glm-oc"} and list(b.cooling) == ["opencode-go"]
    a.provider_failed("ds-flash", Ending.RATE_LIMITED, "429 rate limit reached; retry-after: 20000")
    asyncio.run(a.flush())
    assert set(json.loads(box.files[H.RUNNER_STATE])["cooling"]) == {"opencode-go", model}
    assert H.clear_cooling(client, cfg, ["opencode-go"]) == (["opencode-go", model], [])
    b.load_conform()
    assert b.avoid() == set() and H.read_runners(client, cfg).active(time.time()) == []


def test_a_spent_model_allowance_cools_that_model_and_a_spent_credit_the_provider():
    """OpenCode Go meters each model: its 429 `Go usage limit exceeded` cools one model, its 402 the whole account."""
    import time

    from magi.runtime.ending import Ending
    from magi.runtime.provider_errors import stop_for_error
    model = "opencode-go/deepseek-v4.1-flash"
    cfg = frozen_cfg()
    cfg["runtime"]["providers"] = {"opencode-go": {"rate_limit": "model"}}
    client, _ = _writable_runner(cfg["runtime"]["runners"]["pi"]["container"])
    spent = '429 {"type":"error","error":{"type":"GoUsageLimitError","message":"Go usage limit exceeded"}}'
    a = _capacity_over(client, cfg, save=True)
    cool = a.provider_failed("ds-go", Ending(stop_for_error(spent)), spent)
    assert cool is not None and (cool.key, cool.cause) == (model, "rate_limit")
    assert a.avoid() == {"ds-flash", "ds-go"} and 3590 < cool.until - time.time() <= 3600
    credit = '402 {"type":"error","error":{"type":"CreditLimitExceeded","message":"Credit limit exceeded."}}'
    cool = a.provider_failed("ds-go", Ending(stop_for_error(credit)), credit)
    assert cool is not None and (cool.key, cool.cause) == ("opencode-go", "billing")
    assert a.avoid() == {"ds-flash", "ds-go", "glm-oc"}


def test_a_heal_probe_waits_out_a_cool_down_doubled_per_failed_run():
    import time

    from magi.clock import utc_precise
    base = 1800.0
    assert [H.heal_after(n, base) for n in (1, 2, 3, 4, 5, 40)] == [1800, 3600, 7200, 14400, H.HEAL_MAX_S, H.HEAL_MAX_S]
    now = time.time()
    assert H.heal_due(utc_precise(now - 1801), 1, now, base) and not H.heal_due(utc_precise(now - 1801), 2, now, base)
    assert not H.heal_due("not a stamp", 1, now, base)


PI_MODELS = """Warning: errors loading models.json:
  providers.x: bad entry
provider     model                context  max-out  thinking  images
anthropic    claude-opus-5-5      1M       128K     yes       yes
mistral      zai-glm-5-3          262.1K   32.8K    yes       no
opencode-go  deepseek-v4.1-flash  1.5M     64K      yes       no
local        tiny                 512      256      no        yes
"""


class PiRunner(MemoryRunner):
    """A pi runner: `--list-models` prints `listing` (every such argv kept in `listed`); every other exec reads the
    record, which archive PUTs write."""

    def __init__(self, listing: str = PI_MODELS, code: int = 0):
        self.listed: list[list[str]] = []

        def answer(cmd, user):
            if "--list-models" not in cmd:
                return None
            self.listed.append(list(cmd))
            return code, listing.encode()
        super().__init__(answer)


def _pi_cfg() -> dict:
    return {"runtime": {"runners": {"pi": {"container": "magi-runner-pi", "driver": "pi",
                                           "command": ["pi", "--mode", "rpc", "-ne", "-e", "/opt/auth.ts", "--no-themes"]},
                                    "gone": {"container": "magi-runner-gone", "driver": "pi",
                                             "command": ["pi", "--mode=rpc"]}}},
            "bindings": {"opus": {"runner": "pi", "model": "anthropic/claude-opus-5-5"},
                         "opus-low": {"runner": "pi", "model": "anthropic/claude-opus-5-5"},
                         "glm": {"runner": "pi", "model": "mistral/zai-glm-5-3"},
                         "unlisted": {"runner": "pi", "model": "anthropic/claude-nope"},
                         "elsewhere": {"runner": "gone", "model": "local/tiny"}},
            "roles": {"screen": {"binding": "glm", "fallback": ["opus"], "needs": ["images"]},
                      "handler": {"binding": "glm", "fallback": ["opus"]}}}


def test_pi_lists_its_models_image_input_and_context_window():
    from magi.runtime.plumbing import pi_models
    assert pi_models(PI_MODELS) == {
        "anthropic/claude-opus-5-5": {"images": True, "context": 1_000_000},
        "mistral/zai-glm-5-3": {"images": False, "context": 262_100},
        "opencode-go/deepseek-v4.1-flash": {"images": False, "context": 1_500_000},
        "local/tiny": {"images": True, "context": 512}}
    assert pi_models("") == {} and pi_models("No models available.\n") == {}


def test_model_data_is_read_once_per_runner_through_its_command_without_its_mode():
    from magi.runtime.plumbing import model_capabilities
    pi = PiRunner()
    cfg = _pi_cfg()
    caps, problems = model_capabilities(Client({"magi-runner-pi": pi}), cfg,
                                        ["opus", "opus-low", "glm", "unlisted", "elsewhere"])
    assert pi.listed == [["pi", "-ne", "-e", "/opt/auth.ts", "--no-themes", "--list-models"]]      # one read, the mode dropped
    assert caps == {"opus": {"images": True, "context": 1_000_000}, "opus-low": {"images": True, "context": 1_000_000},
                    "glm": {"images": False, "context": 262_100}}                                # unlisted: unknown
    assert [p.split(":")[0] for p in problems] == ["gone"]                                       # the runner not read
    failing = PiRunner("pi: unknown option", code=1)
    caps, problems = model_capabilities(Client({"magi-runner-pi": failing}), cfg, ["opus"])
    assert caps == {} and len(problems) == 1 and problems[0].startswith("pi:")
    assert "exited 1" in problems[0] and "unknown option" in problems[0]         # the exit status and pi's own output
    assert model_capabilities(None, cfg, ["opus"]) == ({}, [])


def test_conform_caches_each_models_capabilities_next_to_the_conform_record_and_a_screen_pick_skips_one_without_images(
        monkeypatch):
    """A heal probe carries no model data and no failure cause, so it leaves both as the last conform run wrote
    them."""
    import asyncio

    from magi.runtime import conform as C

    async def passing(rt, name, facets=None):
        res = C.Conformance(name, rt.cfg["bindings"][name]["model"], facets=tuple(facets or ()))
        res.passed = dict.fromkeys(C.FACETS, True)
        return res
    monkeypatch.setattr(C, "conform_binding", passing)
    pi, cfg = PiRunner(), _pi_cfg()
    client = Client({"magi-runner-pi": pi})
    rt = SimpleNamespace(client=client, cfg=cfg)
    logs: list[str] = []
    results = asyncio.run(C.conform(rt, ["opus", "glm", "unlisted"], log=logs.append))   # type: ignore[arg-type]
    assert [r.capabilities for r in results] == [{"images": True, "context": 1_000_000},
                                                 {"images": False, "context": 262_100}, None]
    assert H.record_conform(client, cfg, results) == []
    H.record_conform(client, cfg, [H.ProbeResult("glm", False)])                   # a heal probe: no model data
    record = json.loads(pi.files[H.RUNNER_STATE])
    assert record["capabilities"] == {"anthropic/claude-opus-5-5": {"images": True, "context": 1_000_000},
                                      "mistral/zai-glm-5-3": {"images": False, "context": 262_100}}
    assert set(record["conform"]) == {"opus", "glm", "unlisted"}
    recs = H.read_runners(client, cfg)
    assert recs.capabilities == {"opus": {"images": True, "context": 1_000_000},
                                 "opus-low": {"images": True, "context": 1_000_000},
                                 "glm": {"images": False, "context": 262_100}}
    seen: list[str] = []
    cap = _capacity_over(client, cfg, log=seen.append)                              # glm failed once: kept as the primary
    assert cap.capabilities == recs.capabilities
    assert cap.pick("screen").name == "opus" and cap.pick("handler").name == "glm"   # type: ignore[union-attr]
    cap.pick("screen")
    assert sum("glm" in m and "images" in m for m in seen) == 1                       # logged once

    results[1].passed["end_turn"], results[1].error = False, "429 from the provider"
    H.record_conform(client, cfg, results)
    H.record_conform(client, cfg, [H.ProbeResult("glm", False)])                   # the probe says not what failed: the run's word stays
    whys = {b["name"]: b["why"] for b in VM.binding_conform(cfg, client)}
    assert whys["glm"] == "failed: end_turn; 429 from the provider" and whys["opus"] == ""


def test_a_record_without_model_data_or_with_a_malformed_entry_leaves_the_capability_unknown():
    cfg = _pi_cfg()
    old = holding(runner_state(opus=RECORDS["ok"]))                               # written before model data was kept
    assert H.read_runners(Client({"magi-runner-pi": old}), cfg).capabilities == {}
    odd = holding({**runner_state(), "capabilities": {"anthropic/claude-opus-5-5": {"images": "yes", "context": 0},
                                                      "mistral/zai-glm-5-3": {"images": False, "context": True}}})
    assert H.read_runners(Client({"magi-runner-pi": odd}), cfg).capabilities == {"glm": {"images": False}}
    assert H.read_runners(Client({"magi-runner-pi": holding({"capabilities": ["not", "a", "map"]})}),
                          cfg).capabilities == {}
    assert H.capabilities_of(None) is None and H.capabilities_of({"context": 4096}) == {"context": 4096}
