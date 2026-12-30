"""The web's audit lines, one per HTTP request that changes state and per terminal connect, refused ones included, and
the trail as the Audit log page reads it (docs/architecture/web.md, Audit).

No secret may reach the trail. A field named like a secret is redacted, and on a command route so is every field the
command does not declare plain. A route that posts a document's text records each field by its length alone. Every other
value, the path and the user agent pass the ledger's secret detector, which reads a text whole before any cut."""
from __future__ import annotations

import json
import logging
import re
from collections.abc import Callable
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from magi.commands import REGISTRY
from magi.commands import audit as TRAIL
from magi.commands.audit import entry, noted, write
from magi.commands.console import redact as redact_line
from magi.commands.paging import page_asked
from magi.engagement.layout import engagements
from magi.redaction import cut_redacted, looks_like_secret_key, redact_secret_text

from .urls import ENGAGEMENT_COMMAND, ROOT_COMMAND, engagement_of, posts_document, terminal_of

MUTATING = frozenset({"POST", "PUT", "PATCH", "DELETE"})
# field names the audit hides beyond those the ledger's detector reads as a secret's (`looks_like_secret_key`)
_EXTRA_SECRET_FIELD = re.compile(r"cred|key|auth|brief|cookie|session|passcode|tokens", re.IGNORECASE)
_COMMAND_ROUTE = re.compile("|".join(
    "".join("([^/]+)" if p == "{slug}" else "[^/]+" if p.startswith("{") else re.escape(p)
            for p in re.split(r"(\{\w+\})", r))
    for r in (ENGAGEMENT_COMMAND, ROOT_COMMAND)))
# slug -> the fields that are named like a secret and hold none: here `key` is a setting's name
PLAIN_COMMAND_FIELDS: dict[str, frozenset[str]] = {"set": frozenset({"key"}), "reset": frozenset({"key"})}
MAX_BODY = 256 << 10            # form bytes kept for the audit line (the route always gets the full body)
MAX_VALUE = 200                 # longer values are recorded by length only
_NOTES = "magi_audit_notes"

log = logging.getLogger("magi.web.audit")


def note(request: Any, action: str, detail: str, *, ok: bool | None = None, engagement: str | None = None) -> None:
    """Add a route's action and its result to the request's audit line. `ok` is given where the response alone would
    misread the outcome, `engagement` where neither the path nor a registry line's detail names it."""
    state = request.scope.setdefault("state", {})
    # the engagement is read from the detail as written: `entry` redacts and keys its name
    state.setdefault(_NOTES, []).append({"action": action, "detail": cut_redacted(detail, 400), "ok": ok,
                                         "engagement": engagement or noted(action, detail)})


def secret_field(name: str) -> bool:
    """Whether a field named `name` is hidden on a route that shows plain fields."""
    return looks_like_secret_key(name) or _EXTRA_SECRET_FIELD.search(name) is not None


def _plain_command_fields(slug: str) -> frozenset[str]:
    """The fields of command `slug` the audit line may show, none for an unknown command."""
    cmd = REGISTRY.get(slug)
    if cmd is None:
        return frozenset()
    declared = {p.name for p in cmd.params if not p.secret and not secret_field(p.name)}
    return frozenset(declared | PLAIN_COMMAND_FIELDS.get(slug, frozenset()))


def redact_form(fields: list[tuple[str, str]], path: str) -> dict[str, str]:
    """The fields of a request to `path` as an audit line keeps them. A name is judged as it was sent, and recorded as
    the secret detector leaves it."""
    route = _COMMAND_ROUTE.fullmatch(path)
    plain = _plain_command_fields(next(g for g in route.groups() if g)) if route else None
    document = posts_document(path)
    out: dict[str, str] = {}
    for k, v in fields:
        if secret_field(k) if plain is None else k not in plain:
            v = f"[redacted {len(v)} chars]" if v else ""
        elif document:
            v = f"[{len(v)} chars]"
        else:
            v = redact_secret_text(redact_line(v))
            if len(v) > MAX_VALUE:
                v = f"[{len(v)} chars]"
        k = redact_secret_text(k)
        out[k] = v if k not in out else f"{out[k]} | {v}"
    return out


def _multipart_fields(body: bytes, ctype: str) -> list[tuple[str, str]]:
    m = re.search(r'boundary="?([^";]+)"?', ctype)
    if not m:
        return []
    out: list[tuple[str, str]] = []
    for part in body.split(b"--" + m.group(1).encode()):
        head, sep, value = part.partition(b"\r\n\r\n")
        if not sep:
            continue
        h = head.decode("latin-1")
        name = re.search(r'name="([^"]*)"', h)
        if not name:
            continue
        fname = re.search(r'filename="([^"]*)"', h)
        out.append((name.group(1), f"<file {fname.group(1)}>" if fname else value.removesuffix(b"\r\n").decode("utf-8", "replace")))
    return out


def _json_fields(obj: dict[str, Any], prefix: str = "") -> list[tuple[str, str]]:
    """A JSON object's fields. An input of a nested object is named `outer.inner`, so one named like a secret is
    redacted by its own name."""
    out: list[tuple[str, str]] = []
    for k, v in obj.items():
        if isinstance(v, dict) and v:
            out += _json_fields(v, f"{prefix}{k}.")
        else:
            out.append((f"{prefix}{k}", v if isinstance(v, str) else json.dumps(v)))
    return out


def form_fields(body: bytes, ctype: str) -> list[tuple[str, str]]:
    """The submitted fields of a form or a JSON object, an uploaded file as its name; none for any other body."""
    if ctype.startswith("application/x-www-form-urlencoded"):
        return parse_qsl(body.decode("utf-8", "replace"), keep_blank_values=True)
    if ctype.startswith("multipart/form-data"):
        return _multipart_fields(body, ctype)
    if ctype.startswith("application/json"):
        try:
            obj = json.loads(body)
        except ValueError:
            return []
        return _json_fields(obj) if isinstance(obj, dict) else []
    return []


def _noted_engagement(notes: list[dict]) -> str | None:
    return next((str(n["engagement"]) for n in notes if n.get("engagement")), None)


def _header(scope: dict, name: bytes) -> str:
    for k, v in scope.get("headers") or []:
        if k == name:
            return v.decode("latin-1")
    return ""


def _who(scope: dict, authed: Callable[[dict], bool]) -> dict[str, Any]:
    client = scope.get("client")
    return {"client": client[0] if client else None, "ua": _header(scope, b"user-agent"), "authed": authed(scope)}


class AuditMiddleware:
    """Pure ASGI: writes the audit lines. The body is copied as the route reads it, never consumed."""

    def __init__(self, app, *, root: Path, authed: Callable[[dict], bool], public: tuple[str, ...] = ()):
        self.app = app
        self.root = Path(root)
        self.authed = authed
        self.public = public            # paths that answer without a session (an anonymous POST there is not refused)

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http" and scope["method"] in MUTATING:
            await self._http(scope, receive, send)
        elif scope["type"] == "websocket":
            await self._ws(scope, receive, send)
        else:
            await self.app(scope, receive, send)

    async def _http(self, scope, receive, send):
        notes: list[dict] = scope.setdefault("state", {}).setdefault(_NOTES, [])
        body = bytearray()
        status: dict[str, Any] = {}

        async def tee():
            msg = await receive()
            if msg["type"] == "http.request" and len(body) < MAX_BODY:
                body.extend(msg.get("body", b"")[: MAX_BODY - len(body)])
            return msg

        async def spy(msg):
            if msg["type"] == "http.response.start":
                status["code"] = msg["status"]
                for k, v in msg.get("headers") or []:
                    if k == b"location":
                        status["location"] = v.decode("latin-1")
            await send(msg)

        try:
            await self.app(scope, tee, spy)
        except Exception:
            status.setdefault("code", 500)
            raise
        finally:
            self._record_http(scope, bytes(body), status, notes)

    def _record_http(self, scope, body: bytes, status: dict, notes: list[dict]) -> None:
        code = int(status.get("code") or 0)
        loc = status.get("location") or ""
        bad = ("bad", "1") in parse_qsl(urlsplit(loc).query)
        path = scope.get("path", "")
        who = _who(scope, self.authed)
        anonymous = not who["authed"] and path not in self.public
        stated = [n["ok"] for n in notes if n.get("ok") is not None]
        outcome = ("error" if code >= 500 or not code else "refused" if code >= 400 or anonymous
                   else ("ok" if all(stated) else "refused") if stated else "refused" if bad else "ok")
        rec = entry("; ".join(n["action"] for n in notes) or f"{scope['method']} {redact_secret_text(path)}",
                    "; ".join(n["detail"] for n in notes), root=self.root, method=scope["method"], path=path,
                    engagement=engagement_of(path) or _noted_engagement(notes), status=code, outcome=outcome, **who,
                    form=redact_form(form_fields(body, _header(scope, b"content-type")), path))
        write(self.root, rec)
        log.info("audit %s %s -> %s", rec["method"], rec["path"], code, extra={"audit": {k: rec[k] for k in ("action", "outcome", "client")}})

    async def _ws(self, scope, receive, send):
        done: list[bool] = []
        path = scope.get("path", "")

        def record(outcome: str, code: int | None = None) -> None:
            if done:
                return
            done.append(True)
            write(self.root, entry("terminal.open", terminal_of(path) or "", root=self.root,
                                   method="WS", path=path, engagement=engagement_of(path), status=code, outcome=outcome,
                                   **_who(scope, self.authed)))

        async def spy(msg):
            if msg["type"] == "websocket.accept":
                record("open")
            elif msg["type"] == "websocket.close":
                record("refused", msg.get("code"))
            await send(msg)

        try:
            await self.app(scope, receive, spy)
        finally:
            record("refused")


def audit_view(ctx, engagement: str, action: str, outcome: str, page: str) -> dict[str, Any]:
    """A page of the audit trail for the filters, with the actions to pick from in words. An archive's name reads that
    archive's own trail, any other `engagement` filters the root's."""
    eng, act, out = engagement.strip(), action.strip(), outcome.strip()
    num = page_asked(page)
    t, _, s = eng.partition("/")
    if ctx.archived(s):
        path = ctx.eng_dir(t, s, archived=True) / TRAIL.ENGAGEMENT_TRAIL
        p = TRAIL.read_page(path, action=act, outcome=out, page=num)
    else:
        path = ctx.root / TRAIL.AUDIT_FILE
        p = TRAIL.read_page(path, engagement=eng, action=act, outcome=out, page=num)
    f = {"engagement": eng, "action": act, "outcome": out}
    names = {f"cmd.{slug}": cmd.label for slug, cmd in REGISTRY.items()} | {m: f"Another request ({m})" for m in MUTATING}
    return {"p": p, "f": f, "actions": [{"id": a, "label": names.get(a, a)} for a in p.actions], "outcomes": TRAIL.OUTCOMES, "no_eng": TRAIL.NO_ENGAGEMENT, "filtered": any(f.values()),
            "file": path.relative_to(ctx.root),
            "archives": [f"{td}/{name}" for td, name, _d in engagements(ctx.root, archived=True)]}
