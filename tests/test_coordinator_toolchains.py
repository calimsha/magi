"""A repository's toolchains (`installs.toolchains`): the coordinator asks for each through the tool gate, once per
repository and id, and the repository's handler stages start once each install ended, failed or was denied."""
import asyncio
import threading

from fixtures.agent import FakeAgent
from fixtures.coordinator import (
    CFG,
    DELIV,
    FakeRuntime,
    _closing,
    calls_of,
    coordinator,
    handback,
    hold_target,
    idle_runtime,
    open_gates,
    run_until,
    scout_script,
)
from fixtures.engyaml import amend_engagement, new_engagement
from fixtures.ledger_seed import journal_of, seed
from fixtures.pod import FakeExec

from magi.coordinator import gate_kinds as GK
from magi.coordinator import installs as IN
from magi.coordinator import stages as ST
from magi.exec.service import ExecError
from magi.pods import provisioning as PV
from magi.state import EventStore
from magi.state import tracks as TR

REPO, OTHER, INSTANCE = "git.example/acme/shop", "git.example/acme/billing", "http://127.0.0.1:8080"
SURFACE = f"{REPO}#auth-session"
AUTH_SESSION = ("auth-session", "its login controller binds the session")     # SURFACE's slug and its reason
# One name of each toolchain's `languages`.
NAMES = {"toolchain-c": "c++", "toolchain-java": "kotlin", "toolchain-node": "typescript", "toolchain-python": "py",
         "toolchain-go": "golang", "toolchain-rust": "rust", "toolchain-php": "php", "toolchain-ruby": "ruby",
         "toolchain-dotnet": "c#"}
DOTNET = {"tool": "toolchain-dotnet", "code": 0, "tail": "== toolchain-dotnet  10.0.403\n   ok\n", "seconds": 38.0,
          "timed_out": False}
DOTNET_FOR = {"tool": "toolchain-dotnet", "for": REPO}     # the facts of REPO's toolchain-dotnet gate


def _comp(path: str, language: str | None, si: str = REPO) -> dict:
    return {"path": path, "scope_item": si, "language": language}


def _called(*components: dict) -> IN.Toolchains:
    return IN.toolchains({}, {"components": list(components)}, REPO, PV.manifest())


def _component(path: str, language: str, si: str = REPO) -> dict:
    return {"kind": "map.upsert_component", "component": path, "scope_item": si, "language": language}


def _audit(tmp_path, type_: str = "codeaudit"):
    scope = {"in": [{"kind": "repo", "value": REPO, "commit": "0" * 40}, {"kind": "local_instance", "value": INSTANCE}]}
    return amend_engagement(new_engagement(tmp_path / "e", "e", type_, mode="supervised", cfg=CFG), scope=scope,
                           checklists=[], roe=lambda was: {**(was or {}), "installs": "auto"})


def _inventory(call: dict) -> dict:
    """REPO's scout maps one component, its language spelled as a worker may; the instance's maps nothing."""
    return handback("inventoried", emit=[_component("src/Shop.Web", " CSharp ")] if call["scope_item"] == REPO else [])


def _repo_stages(rt) -> list[str]:
    """The rows of REPO (itself or its surface) a handler stage started on, in order."""
    return [si for si in calls_of(rt, "handler", "scope_item") if TR.host_of(si) == REPO]


def _resumed(tmp_path, *components: dict):
    """A code audit whose ledger holds its scope, rows and `components`, as an earlier run left it."""
    d = _audit(tmp_path)
    coordinator(d, idle_runtime(), DELIV).close()
    store = seed(d, REPO, INSTANCE)
    for x in components:
        store.apply(x)
    return d


# ---------------------------------------------------------------- the rule


def test_each_toolchain_is_called_for_by_a_language_it_lists_in_manifest_order():
    components = [_comp(f"src/{tool}", lang) for tool, lang in reversed(NAMES.items())]
    assert _called(*components) == IN.Toolchains(tuple(i for i in PV.manifest() if i in NAMES), ())


def test_a_language_is_read_stripped_and_in_any_case():
    assert _called(_comp("src/Web", "  CSharp "), _comp("ui", "TypeScript")) == IN.Toolchains(
        ("toolchain-node", "toolchain-dotnet"), ())


def test_multi_markdown_and_a_language_no_toolchain_lists_call_for_nothing_and_the_last_is_unknown():
    """The unknown one is returned normalised and once, for the caller to journal."""
    assert _called(_comp("src", "multi"), _comp("docs", "Markdown"), _comp("legacy", " COBOL"), _comp("more", "cobol"),
                   _comp("none", None), _comp("blank", " ")) == IN.Toolchains((), ("cobol",))


def test_two_components_of_one_language_call_for_its_toolchain_once():
    assert _called(_comp("src/api", "go"), _comp("cmd/cli", "Go")) == IN.Toolchains(("toolchain-go",), ())


def test_a_component_of_another_repository_row_is_not_counted_and_one_of_its_own_surface_is():
    assert _called(_comp("src", "rust", si=OTHER), _comp("src/auth", "php", si=SURFACE)) == IN.Toolchains(
        ("toolchain-php",), ())


# ---------------------------------------------------------------- through the coordinator


def test_a_pod_that_cannot_be_asked_what_it_holds_has_each_toolchain_asked_for(tmp_path):
    class Down(FakeExec):
        def sh(self, script, *, args=(), stdin=None):
            raise ExecError("container exegol-e not found")

    d = _resumed(tmp_path, _component("cmd/api", "go"))
    coordinator(d, idle_runtime(), pod=Down(dict(DELIV), packages=("golang-go",))).close()
    assert [g["facts"] for g in open_gates(d, None)] == [{"tool": "toolchain-go", "for": REPO}]
    assert journal_of(d, "target") == []


def test_a_restart_says_once_more_which_toolchains_the_pod_holds_and_asks_for_none(tmp_path):
    """The journal says each once per coordinator, however many passes look."""
    d = _resumed(tmp_path, _component("cmd/api", "go"), _component("legacy", "cobol"))
    for runs in (1, 2):
        c = coordinator(d, idle_runtime(), pod=FakeExec(dict(DELIV), packages=("golang-go",)))
        for _ in range(3):
            ST.ask_toolchains(c)
        c.close()
        said = [e["text"] for e in journal_of(d, "target")]
        assert [sum(words in t for t in said) for words in ("already installed", "cobol")] == [runs, runs]
    assert open_gates(d, None) == []


def test_the_coordinators_toolchain_gate_names_manifest_ids_only_and_nothing_of_the_maps_text(tmp_path):
    """The gate holds the manifest id and the operator's scope value: no path, package or component text of the
    map."""
    path, spelled = "src/Shop.Web/Areas/Admin", "  C#  "
    d = _resumed(tmp_path, _component(path, spelled))
    coordinator(d, idle_runtime(), DELIV).close()
    [g] = open_gates(d, None)
    assert g["facts"] == DOTNET_FOR
    assert g["next_step"] == GK.toolchain_gate(REPO, PV.manifest()["toolchain-dotnet"])["next_step"]
    assert path not in g["next_step"] and spelled.strip().lower() not in g["next_step"].lower()


def test_two_repositories_whose_scope_values_differ_past_the_cut_get_a_gate_and_a_hold_each(tmp_path):
    """The reason is cut at REASON_MAX, and the digest leading it keeps one gate per repository."""
    a, b = (f"git.example/acme/{'x' * 232}{n}" for n in (1, 2))
    assert len(a) == len(b) == 250
    scope = {"in": [{"kind": "repo", "value": v, "commit": "0" * 40} for v in (a, b)]}
    d = amend_engagement(new_engagement(tmp_path / "e", "e", "codeaudit", mode="supervised", cfg=CFG), scope=scope)
    coordinator(d, idle_runtime(), DELIV).close()
    store = seed(d, a, b)
    for v in (a, b):
        store.apply(_component(f"src/Web{v[-1]}", "csharp", si=v))     # a component is keyed by its path
    c = coordinator(d, idle_runtime(), DELIV)
    gates = open_gates(d, None)
    assert sorted(g["facts"]["for"] for g in gates) == [a, b] and len({g["next_step"] for g in gates}) == 2
    assert GK.toolchain_waits(c.store.state) == {a, b}
    c.close()


def _two_surfaces(role: str, call: dict) -> dict:
    """REPO's scout maps a language no toolchain lists; its auth-session surface's stage records Go as it ends."""
    if role == "scout":
        return handback("inventoried", emit=[_component("site", "asp")] if call["scope_item"] == REPO else [])
    if role == "handler":
        late = [_component("src/Shop.Cli", "go")] if call["scope_item"] == SURFACE else []
        return handback("done", coverage_verdict="clean", emit=late)
    return _closing(role, call)


def test_a_repositorys_toolchain_is_installed_between_its_scouts_landing_and_its_first_stage(tmp_path):
    d, inst = _audit(tmp_path), FakeAgent(install=DOTNET)
    rt = FakeRuntime(scout_script(_inventory)[0])
    assert asyncio.run(asyncio.wait_for(coordinator(d, rt, DELIV, installer=inst).run(), 20)) == "done"
    assert inst.calls == [("install_tool", "toolchain-dotnet")] and _repo_stages(rt) == [REPO]
    events = EventStore(d).log.events()
    landed = next(e["seq"] for e in events if e["kind"] == "target.memory" and e["scope_item"] == REPO
                  and not e.get("rescout"))
    [step] = [e for e in events if e["kind"] == "gate.open" and e.get("facts") == DOTNET_FOR]
    closed = next(e["seq"] for e in events if e["kind"] == "gate.close" and e.get("next_step") == step["next_step"])
    assert landed < step["seq"] < closed < next(e["seq"] for e in events if e["kind"] == "handler.spawn"
                                                and e["scope_item"] == REPO)


def test_close_out_waits_for_the_install_a_repositorys_last_stage_asked_for(tmp_path):
    d = _resumed(tmp_path, _component("site", "asp"))
    for slug, why in (AUTH_SESSION, ("crypto", "it signs its session tokens")):
        EventStore(d).apply(TR.surface_event(REPO, slug, why), actor="operator")
    rt, installed = FakeRuntime(_two_surfaces), threading.Event()
    other = hold_target(rt, f"{REPO}#crypto")
    inst = FakeAgent(install={**DOTNET, "tool": "toolchain-go"}, hold=installed)
    c = coordinator(d, rt, DELIV, installer=inst)

    async def flow() -> str:
        run = await run_until(c, lambda: inst.calls)
        other.set()
        await asyncio.sleep(0.5)
        assert not run.done() and GK.toolchain_waits(EventStore(d).state) == {REPO} and not c.running
        installed.set()
        return await asyncio.wait_for(run, 10)
    assert asyncio.run(flow()) == "done" and open_gates(d, None) == []


def test_two_repositories_whose_names_differ_by_a_slug_are_each_asked_for_their_own_toolchains_alone(tmp_path):
    """`shop` and `shop#release-1` are two repository rows, neither a track of the other."""
    release = f"{REPO}#release-1"
    d = amend_engagement(new_engagement(tmp_path / "e", "e", "codeaudit", mode="supervised", cfg=CFG),
                         scope={"in": [{"kind": "repo", "value": v, "commit": "0" * 40} for v in (REPO, release)]})
    coordinator(d, idle_runtime(), DELIV).close()
    store = seed(d, REPO, release)
    store.apply(_component("src/shop", "python"))
    store.apply(_component("src/core", "rust", si=release))
    c = coordinator(d, idle_runtime(), DELIV)
    assert sorted((g["facts"]["for"], g["facts"]["tool"]) for g in open_gates(d, None)) == [
        (REPO, "toolchain-python"), (release, "toolchain-rust")]
    c.close()
