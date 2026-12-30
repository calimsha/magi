"""The one context of the web's routes, and with it what a read and a write may open.

A read opens the ledger read-only, and an archived engagement only where it asks for one. A route that records events
opens the ledger writable, never an archive's. A command runs with the registry's context (`cmd_ctx`), whose audit line
joins the request's. A read of the pod withholds the files of the credentials (`withheld`). A route asks the context for
the configuration at each request, so an edit of harness.yaml applies to the next one."""
from __future__ import annotations

import threading
from collections.abc import Callable, Collection, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from fastapi import HTTPException, Request

from magi.agent import AgentClient
from magi.commands import REGISTRY, CommandError, Ctx, available_actions
from magi.commands.core import Candidate, Command, Outcome, Source
from magi.commands.runs import RunManager
from magi.config.schema import HarnessConfigError, HarnessFile
from magi.engagement.layout import NotAnEngagement, RunRead, archive_ref, engagement_dir
from magi.engagement.loader import EngagementError, load_engagement
from magi.engagement.settings import Effective, effective_in
from magi.exec.dockerapi import EnvClient
from magi.runtime import maintenance as M
from magi.state import EventStore
from magi.state.secret_gate import recorded_creds, ref_text

from . import audit as AU
from . import pods as P

UNAVAILABLE = "unavailable"             # all a page says of a pod file it withholds


class WebContext:
    def __init__(self, root: Path, hpath: Path, *, runs: RunManager | None = None,
                 agent_factory: Callable[[], Any] | None = None, docker_client: Any = None):
        self.root = root
        self.hpath = hpath                          # the one harness.yaml this app reads and writes
        self._cfg_file = HarnessFile(hpath)
        self._cfg_lock = threading.Lock()
        self.agent_factory = agent_factory or AgentClient
        self.docker = EnvClient(docker_client)      # made on first use; its calls block, so they go to a worker thread
        self.runs = runs or RunManager(docker=self.docker, long_docker=self.docker.long)
        self.stack = M.Stack(self.docker, root, self.runs.container, long_docker=self.docker.long, agent=self.agent,
                             harness=hpath)
        self.conform = M.ConformJobs(self.stack, self.runs, root / M.CONFORM_LOG)

    @property
    def cfg(self) -> dict:
        """The harness.yaml in force, read again when the file changes. An edit that does not validate leaves the last
        good config; {} before any good load."""
        try:
            return self.loaded_cfg()
        except HarnessConfigError:
            return {}

    def loaded_cfg(self) -> dict:
        """`cfg`, but HarnessConfigError before any good load: for a caller that must not take a file that does not load
        for the defaults."""
        with self._cfg_lock:
            return self._cfg_file.current()

    @property
    def cfg_error(self) -> str | None:
        """Why the file on disk is not the config in use (None when it is)."""
        with self._cfg_lock:
            self._cfg_file.reload_if_changed()
            return self._cfg_file.error

    def close(self) -> None:
        self.docker.close()

    def agent(self):
        """A new host-agent client. Its calls block, so they go to a worker thread."""
        return self.agent_factory()

    @staticmethod
    def archived(s: str) -> bool:
        """Whether `s` names an archived engagement, `<slug>@<stamp>`."""
        return archive_ref(s) is not None

    def eng_dir(self, t: str, s: str, *, archived: bool = False) -> Path:
        """The directory of engagement `t/s` by the one directory rule, else 404. Only a read view passes `archived`, so
        nothing that writes, runs a command or reaches the pod ever holds an archive."""
        try:
            return engagement_dir(self.root, t, s, archived=archived and self.archived(s))
        except NotAnEngagement:
            raise HTTPException(404, f"no engagement {t}/{s}") from None

    def store(self, t: str, s: str, *, write: bool = False, archived: bool = False) -> EventStore:
        """The engagement's ledger, read-only unless `write`, which an archive never gets. A ledger that does not open,
        a newer MAGI's or a damaged one, is a 409."""
        if write and archived:
            raise ValueError("an archived engagement is read-only")
        d = self.eng_dir(t, s, archived=archived)
        try:
            return EventStore(d, readonly=not write, keep=True)
        except Exception as e:  # noqa: BLE001 - any open failure is the read's reason
            raise HTTPException(409, f"ledger of {t}/{s} unreadable: {str(e)[:200]}") from None

    @contextmanager
    def reading(self, t: str, s: str, *, archived: bool = False) -> Iterator[EventStore]:
        """The engagement's ledger for one response: read-only and pinned to one version, so all parts of the response
        agree. A route opens it here once and passes the store on."""
        st = self.store(t, s, archived=archived)
        try:
            with st.pinned():
                yield st
        finally:
            st.close()

    def state(self, t: str, s: str, *, archived: bool = False) -> dict[str, Any]:
        """The ledger state now, for a response that reads nothing else of the ledger; any other uses `reading`."""
        with self.store(t, s, archived=archived) as st:
            return st.state

    def withheld(self, t: str, s: str, st: EventStore) -> list[str]:
        """The workspace paths whose files no read of the pod shows: the provided credentials' on every engagement, and
        on one that gates secrets also those its recorded credentials name in the version `st` reads."""
        provided = [pc.ref for pc in self.eng_of(t, s).roe.provided_credentials]
        if not st.secret_gated():
            return provided
        # a `ref:` names no file
        return [*provided, *(ref for ref in recorded_creds(st.state) if ref_text(ref) is None)]

    def effective(self, st: EventStore) -> Effective:
        """The settings in force of the engagement whose ledger is `st`; a 404 when they do not read."""
        try:
            return effective_in(st, self.cfg)
        except (EngagementError, HarnessConfigError) as e:
            raise HTTPException(404, str(e)) from None

    def eng_of(self, t: str, s: str):
        try:
            return load_engagement(self.eng_dir(t, s))
        except EngagementError as e:
            raise HTTPException(404, str(e)) from None

    def cmd_ctx(self, request: Request | None, t: str | None, s: str | None, source: Source = "web", *,
                cmd: Command | None = None, readonly: bool = False, pod: dict[str, Any] | None = None,
                store: EventStore | None = None, state: dict[str, Any] | None = None, run: RunRead | None = None) -> Ctx:
        """The registry's context for a web request, whose audit line takes the command's. `readonly` is for a listing
        of what is available. `pod`, `store`, `state` and `run` are what the caller has read already."""
        # a command judges the run as it stands when it runs, never as a page read it
        if run is not None and not readonly:
            raise ValueError("a page's read of the run serves a read-only listing alone")
        # a root command names no engagement, wherever it was typed
        d = self.eng_dir(t, s) if t is not None and s is not None and not (cmd is not None and cmd.root) else None

        def note(action: str, detail: str, ok: bool) -> None:
            if request is not None:
                AU.note(request, action, detail, ok=ok)

        return Ctx(root=self.root, eng_dir=d, source=source, runs=self.runs, cfg=lambda: self.cfg, docker=self.docker,
                   cfg_error=lambda: self.cfg_error,
                   pods_for=lambda e: P.AgentPods(e, lambda: self.cfg, self.docker, self.agent),
                   wrapper_remove=P.agent_wrapper_remove(self.agent), installer=self.agent, stack=self.stack,
                   conform=self.conform, audit=note, readonly=readonly,
                   pod_status=pod, _store=store, _state=state, _run=run, lent=store is not None)

    @contextmanager
    def listing(self, t: str, s: str, *, pod: bool | dict[str, Any] = True, store: EventStore | None = None,
                state: dict[str, Any] | None = None, run: RunRead | None = None) -> Iterator[Ctx]:
        """The read-only registry context that lists what is available. `pod`: True asks Docker when a command needs its
        status, False leaves it unknown. With the response's own `store`, `state` and `run` the two agree."""
        c = self.cmd_ctx(None, t, s, readonly=True,
                         pod=None if pod is True else {"status": "unknown"} if pod is False else pod,
                         store=store, state=state, run=run)
        try:
            yield c
        finally:
            c.close()

    @staticmethod
    def records(c: Ctx, *, slugs: Collection[str] | None = None, target: str | None = None) -> dict[str, dict[str, Any]]:
        """Slug → the registry's availability record, for every command or only `slugs`. With `target` a record says why
        its command does not take that one."""
        return {a["slug"]: a for a in available_actions(c, target, slugs)}

    @staticmethod
    def candidates(c: Ctx, slug: str, given: dict[str, str]) -> dict[str, list[Candidate]]:
        """The candidates of each argument of command `slug` that names a thing, given the arguments a form holds so
        far; a 409 where what they are read from does not answer."""
        cmd = REGISTRY[slug]
        try:
            return {p.name: cmd.candidates(c, p.name, given) for p in cmd.params if p.of}
        except (CommandError, EngagementError, M.AgentError) as e:
            raise HTTPException(409, str(e)) from None

    def actions(self, t: str, s: str, *, slugs: Collection[str] | None = None, pod: bool | dict[str, Any] = True,
                target: str | None = None, store: EventStore | None = None, state: dict[str, Any] | None = None,
                run: RunRead | None = None) -> tuple[dict[str, dict[str, Any]], dict[str, Any]]:
        """(the `records` of engagement `t/s` now, the pod's status), read as `listing` reads them. An archived
        engagement offers no command and has no pod."""
        if self.archived(s):
            return {}, {"status": "archived"}
        with self.listing(t, s, pod=pod, store=store, state=state, run=run) as c:
            return self.records(c, slugs=slugs, target=target), c.pod

    @staticmethod
    def worded(o: Outcome) -> str:
        """What the operator reads of a command's outcome; a 409 is one the state or the ledger refused."""
        return f"refused: {o.message}" if o.status == 409 else o.message
