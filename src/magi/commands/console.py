"""The grammar of a console line, `/name pos… [--flag] [--key=value]`, read from the registry.

- Positionals fill the command's positional arguments in order. A free text takes the rest of the line as typed. A list
  takes the remaining words, or one word whose items are joined by commas.
- A list option repeats: `--scope=a --scope=b`.
- A value with spaces is written as a JSON string or object: `--stop="every path tried"`.
- `--yes` confirms, `--confirm=TEXT` gives a typed confirmation.
- A command without positional arguments also takes a flag that is off by default as a bare word: `/stop now`."""
from __future__ import annotations

from typing import Any

from magi.state.text import LINE_WORD, option_value

from .core import REGISTRY, Command, CommandError, Param

BUILTINS = {"status": "live workers: tool calls/budget, refusal streak, last magi call, turn age",
            "help": "this text"}


def _resolve(text: str) -> tuple[Command, str]:
    """(command, the rest of the line) for a line that starts with `/`. A name of two words goes before one of one
    word."""
    body = text.strip()[1:]
    words = body.split(None, 2)
    head = words[0].lower() if words else ""
    if len(words) > 1 and f"{head}-{words[1].lower()}" in REGISTRY:
        return REGISTRY[f"{head}-{words[1].lower()}"], words[2] if len(words) > 2 else ""
    if head in REGISTRY and " " not in REGISTRY[head].name:
        return REGISTRY[head], body[len(words[0]):]
    raise CommandError(f"unknown command /{head} — /help lists them", 404)


def _option(cmd: Command, params: dict[str, Param], tok: str) -> tuple[str, Any] | None:
    name, eq, word = tok[2:].partition("=")
    value = option_value(word)
    key = name.replace("-", "_")
    if key in ("yes", "y") and not eq:
        return "confirm", "yes"
    if key == "confirm":
        return "confirm", value
    neg = key.startswith("no_") and key[3:] in params and params[key[3:]].kind == "bool"
    p = params.get(key[3:] if neg else key)
    if p is None or p.positional:
        return None
    if p.kind == "bool":
        if eq:
            return p.name, value
        return p.name, not neg
    if not eq:
        raise CommandError(f"{tok} needs a value ({p.flag}=…) — usage: {cmd.usage()}", 400)
    return p.name, value


def parse(text: str) -> tuple[str, dict[str, Any], str | None]:
    """(command slug or built-in, raw arguments, confirmation) of a console line. CommandError when it is malformed or
    does not start with `/`."""
    t = text.strip()
    if not t.startswith("/"):
        raise CommandError("a console command starts with /; any other text is a message to the planner", 400)
    head = t[1:].split(None, 1)[0].lower() if t[1:].strip() else ""
    if head in BUILTINS:
        return head, {}, None
    cmd, rest = _resolve(t)
    raw: dict[str, Any] = {}
    params = {p.name: p for p in cmd.params}
    positional = [p for p in cmd.params if p.positional]
    flags = set() if positional else {p.name for p in cmd.params if p.kind == "bool" and not p.default}
    confirm: str | None = None
    i = 0
    for m in LINE_WORD.finditer(rest):
        tok = m.group(0)
        nxt = positional[i] if i < len(positional) else None
        if nxt is not None and nxt.rest and not tok.startswith("--"):
            raw[nxt.name] = text = rest[m.start():].strip()
            # an option after the secret would be taken as a part of it
            if nxt.secret and any(_option(cmd, params, w) for w in LINE_WORD.findall(text) if w.startswith("--")):
                raise CommandError(f"put the options before the {nxt.metavar} — usage: {cmd.usage()}", 400)
            i += 1
            break
        if tok.startswith("--"):
            opt = _option(cmd, params, tok)
            if opt is None:
                raise CommandError(f"unknown option {tok} — usage: {cmd.usage()}", 400)
            if opt[0] == "confirm":
                confirm = str(opt[1])
            elif params[opt[0]].kind == "list":
                raw.setdefault(opt[0], []).append(opt[1])
            else:
                raw[opt[0]] = opt[1]
            continue
        word = tok.lower().replace("-", "_")
        if word in flags and word not in raw:
            raw[word] = True
            continue
        if nxt is None:
            raise CommandError(f"unexpected {tok!r} — usage: {cmd.usage()}", 400)
        if nxt.kind == "list" and not nxt.commas:
            raw.setdefault(nxt.name, []).append(tok)
            continue
        raw[nxt.name] = tok
        i += 1
    missing = [p for p in positional[i:] if p.required and p.name not in raw]
    if missing:
        raise CommandError(f"usage: {cmd.usage()}", 400)
    return cmd.slug, raw, confirm


def redact(text: str) -> str:
    """A console line as a record may keep it: a command with a secret argument keeps only its name."""
    t = text.strip()
    if not t.startswith("/") or not t[1:].strip():
        return text
    try:
        cmd, rest = _resolve(t)
    except CommandError:
        return text
    if not rest.strip() or not any(p.secret for p in cmd.params):
        return text
    return f"/{cmd.name} [redacted {len(rest.strip())} chars]"


def help_text() -> str:
    hint = {"confirm": "--yes", "typed": "--confirm=<slug>"}
    rows = [(cmd.usage(), cmd.summary + (f" (confirm: {' or '.join(hint[lv] for lv in cmd.asks)})" if cmd.asks else ""))
            for cmd in REGISTRY.values()]
    rows += [(f"/{k}", v) for k, v in BUILTINS.items()]
    w = max(len(u) for u, _ in rows)
    return ("Type a question and the planner answers it in its thread while its session is on. Commands (same names "
            "and options as `magi <command>`):\n" + "\n".join(f"{u:<{w}}  {s}" for u, s in rows))
