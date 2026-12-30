"""The browser whose name an engagement's web requests carry where the operator sets no `roe.scan.user_agent`.

The files of `home_files` give the name, and the headers of `roe.scan.headers` beside it, to the tools that read them from
their configuration. Any other tool sends its own name and none of these unless its command passes them. What the harness
asks of a third party goes by the name alone (`curl -q`), since a header may name the client. Only the name is a browser's:
how a tool opens a connection and orders its headers stays its own."""
from __future__ import annotations

import hashlib
from collections.abc import Sequence
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field

from magi.config import tables

from .models import UserAgent

FILE = "browsers.yaml"          # under content/
RESOLVERS_FILE = "/etc/magi-resolvers"      # in the pod: its own nameservers, a line each (`exec/service.py::RESOLVERS_SH`)


class Browser(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    id: str = Field(pattern=r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
    sends: UserAgent


def load(content: Path) -> dict[str, Browser]:
    """The browsers of `content`/browsers.yaml by id. ValueError when it holds none."""
    if not (rows := tables.load(content / FILE, Browser, "id")):
        raise ValueError(f"{content / FILE}: no browser")
    return rows


_TABLE = tables.Table(FILE, load)


def pick(slug: str) -> str:
    """The name the browser of engagement `slug` sends. The choice goes by each row's id, so a row added or removed
    changes only the engagements it takes or had."""
    return max(_TABLE.read().values(), key=lambda b: hashlib.sha256(f"{slug} {b.id}".encode()).digest()).sends


def quoted(text: str) -> str:
    """`text`, one line, as a string in double quotes: YAML, TOML, a `curl` config file and nmap's script arguments read
    it alike."""
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'


def home_files(name: str, headers: Sequence[str] = ()) -> dict[str, str]:
    """The configuration files, path under the pod's home -> whole content, that give their tools the browser's `name`, the
    `headers` beside it and, to those that ask public resolvers by themselves, the pod's own in their place. Those that ask
    their maker for a newer version at each start are told not to, but nuclei: its `-ut`, the daily refresh of its templates,
    does nothing under that key and says it went well, so a line of the harness's passes `-duc`."""
    sent, still = [quoted(h) for h in (f"User-Agent: {name}", *headers)], "disable-update-check: true\n"
    listed = f"resolvers:\n  - {RESOLVERS_FILE}\n{still}"
    lines = "".join(f"  - {h}\n" for h in sent)
    table = "".join(f"{quoted(k)} = {quoted(v)}\n" for k, _, v in (h.partition(": ") for h in headers))
    return {".config/httpx/config.yaml": f"header:\n{lines}{listed}",
            ".config/nuclei/config.yaml": f"header:\n{lines}resolvers: {RESOLVERS_FILE}\n",
            ".config/katana/config.yaml": f"headers:\n{lines}{listed}",
            ".config/tlsx/config.yaml": listed,
            ".config/dnsx/config.yaml": f"resolver: {RESOLVERS_FILE}\n{still}",
            ".config/naabu/config.yaml": f"r: {RESOLVERS_FILE}\n{still}",
            ".config/ffuf/ffufrc": f"[http]\nheaders = [{', '.join(sent)}]\n",
            ".config/feroxbuster/ferox-config.toml": f"user_agent = {quoted(name)}\n" + (f"[headers]\n{table}" if table else ""),
            ".curlrc": f"user-agent = {quoted(name)}\n" + "".join(f"header = {quoted(h)}\n" for h in headers),
            ".wgetrc": f"user_agent = {name}\n" + "".join(f"header = {h}\n" for h in headers)}
