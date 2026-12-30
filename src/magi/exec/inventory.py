"""What the pod has installed, as the first message of a handler, a scout or a generator tells it (`# Pod tooling`): the
usual tools, the wordlist trees and the top level of the Exegol offline resources.

Exegol installs some tools as nothing but an alias of the interactive shell, which `exec` and `job_start` do not load,
so the section gives the alias's command. The alias file is text of the pod: the probe prints it and runs nothing of it.
"""
from __future__ import annotations

import contextlib
import logging
import re
import shlex
import time
from pathlib import Path

from magi.config.exegol import RESOURCES_DIR
from magi.exec.service import POD_FAILURES

log = logging.getLogger(__name__)

# The usual Exegol toolset, by family — names only, as typed; presence is checked in the container.
TOOL_CANDIDATES = (
    "nmap", "masscan", "rustscan", "naabu", "nuclei", "httpx", "whatweb", "wafw00f", "nikto",
    "ffuf", "feroxbuster", "gobuster", "dirsearch", "wfuzz", "katana", "gau", "waybackurls", "subfinder", "amass", "dnsx",
    "sqlmap", "arjun", "kr", "jwt_tool", "hakrawler", "burpsuite", "mitmproxy", "ysoserial",
    "nxc", "netexec", "secretsdump.py", "psexec.py", "GetUserSPNs.py", "bloodhound-python",
    "ldapsearch", "kerbrute", "certipy", "evil-winrm", "smbclient", "smbmap", "enum4linux-ng", "rpcclient", "responder",
    "hydra", "medusa", "john", "ssh2john.py", "hashcat", "cewl", "crunch",
    "msfconsole", "msfvenom", "jdwp-shellifier", "http-put-server",
    "sliver-client", "chisel", "ligolo-ng", "proxychains4", "socat", "sshuttle", "exegol-history",
    "git-dumper", "trufflehog", "gitleaks", "semgrep", "codeql", "bandit",
    "searchsploit", "python3", "curl", "wget", "nc", "tmux",
    "vncviewer", "xtightvncviewer", "xfreerdp",
)
WORDLIST_DIRS = ("/usr/share/seclists", "/usr/share/wordlists", "/opt/lists", "/usr/share/dirb/wordlists",
                 "/usr/share/wfuzz/wordlist", "/usr/share/nmap/scripts")
OPT_TOOLS = "/opt/tools"
RESOURCE_CAP = 15      # entries listed of RESOURCES_DIR's top level (pre-built binaries, e.g. the ligolo-ng Windows agent)
ALIASES_FILE = "/opt/.exegol_aliases"
ALIASES_MAX = 48 * 1024    # bytes of its alias lines the probe prints (29 KB on `full` 3.2.1), under `service.MAX_CAPTURE`
COMMAND_MAX = 600          # characters of an alias's command the section gives (the longest of `full` 3.2.1, ysoserial's, has 323)
CACHE_NAME = ".pod-tooling.md"
CACHE_TTL_S = 24 * 3600


def probe_command(opt_tools: str = OPT_TOOLS, resources: str = RESOURCES_DIR, aliases: str = ALIASES_FILE) -> str:
    """One POSIX shell line that prints what `render` reads, a line each: the candidates on PATH, the wordlist trees,
    the entry count of `opt_tools`, the first of `resources` (`(+N)`: more remain), then the alias lines."""
    return (f"for t in {' '.join(TOOL_CANDIDATES)}; do command -v \"$t\" >/dev/null 2>&1 && printf '%s ' \"$t\"; done; echo; "
            f"for d in {' '.join(WORDLIST_DIRS)}; do [ -d \"$d\" ] && printf '%s ' \"$d\"; done; echo; "
            f"ls {opt_tools} 2>/dev/null | wc -l; "
            f"if [ -d {resources} ]; then ls -1 {resources} 2>/dev/null | head -n {RESOURCE_CAP} | tr '\\n' ' '; "
            f"t=$(ls -1 {resources} 2>/dev/null | wc -l); [ \"$t\" -gt {RESOURCE_CAP} ] && printf '(+%d) ' $((t - {RESOURCE_CAP})); fi; echo; "
            f"sed -n '/^alias /p' {aliases} 2>/dev/null | head -c {ALIASES_MAX}")


def _field(lines: list[str], i: int) -> list[str]:
    return lines[i].split() if len(lines) > i else []


_ASSIGNMENT = re.compile(r"[A-Za-z_]\w*=")
_PLAIN = re.compile(r"[\w@%+=:,./~-]+", re.ASCII)       # a word the shell takes as it is written
_SCRIPT_SUFFIX = re.compile(r"\.(py|rb|sh|pl)$")


def _aliases(lines: list[str]) -> dict[str, list[str]]:
    """The commands of the `alias <name>=<command>` lines among `lines`, as their words, by name. A line the shell's
    quoting does not close is left out."""
    out: dict[str, list[str]] = {}
    for line in lines:
        try:
            words = shlex.split(line, comments=True)
        except ValueError:
            continue
        if len(words) == 2 and words[0] == "alias":
            name, _, command = words[1].partition("=")
            out[name] = command.split()
    return out


def _spelled(name: str) -> str:
    """`name` as two spellings of one tool share it: without its case and a script's suffix."""
    return _SCRIPT_SUFFIX.sub("", name.lower())


def _command(tool: str, aliases: dict[str, list[str]]) -> str:
    """The command the image's `aliases` give for `tool`, ready to paste, or "" when they give none. Only plain words
    that name a file by its path, at most `COMMAND_MAX` characters, are a command here: the file is the pod's text."""
    named = tool if tool in aliases else next((a for a in aliases if a and _spelled(a) == _spelled(tool)), None)
    if named is None:
        return ""
    words = [named]
    seen: set[str] = set()
    while (at := next((i for i, w in enumerate(words) if not _ASSIGNMENT.match(w)), None)) is not None:
        if (name := words[at]) in seen or name not in aliases:
            break
        seen.add(name)
        words[at:at + 1] = aliases[name]
    text = " ".join(words)
    plain = all(_PLAIN.fullmatch(w) for w in words) and any(w.startswith("/") for w in words)
    return text if plain and len(text) <= COMMAND_MAX else ""


def render(output: str) -> str:
    """The section from `probe_command()`'s output; an absent or empty line is an empty pass."""
    lines = output.splitlines()
    present = set(_field(lines, 0))
    dirs = _field(lines, 1)
    extra = lines[2].strip() if len(lines) > 2 else ""
    resources = _field(lines, 3)
    aliases = _aliases(lines[4:])
    on_path = [t for t in TOOL_CANDIDATES if t in present]
    commands = {t: c for t in TOOL_CANDIDATES if t not in present and (c := _command(t, aliases))}
    missing = [t for t in TOOL_CANDIDATES if t not in present and t not in commands]
    out = [("This pod is an Exegol container: the standard offensive toolset is installed. Use the installed tool for the job "
            "and run long scans as jobs with the tool's own output file; never re-implement a scanner, a fuzzer or a wordlist "
            "loop by hand.")]
    if on_path:
        out.append("Present on PATH: " + ", ".join(on_path) + ".")
    if commands:
        out.append("Installed outside PATH: the name is an alias that `exec` and `job_start` do not load, so run the image's "
                   "own command for it, your arguments after it:")
        out += [f"- {t}: `{c}`" for t, c in commands.items()]
    if dirs:
        out.append("Wordlists / script trees: " + ", ".join(dirs) + ".")
    if extra.isdigit() and int(extra) > 0:
        out.append(f"Plus {extra} tool directories under /opt/tools (not all on PATH: check `ls /opt/tools`).")
    more = ""
    if resources and resources[-1].startswith("(+") and resources[-1].endswith(")"):
        more = " " + resources.pop()
    if resources:
        out.append(f"Exegol offline resources under {RESOURCES_DIR}, top level (pre-built binaries/agents such as the "
                   f"ligolo-ng Windows agent — copy to the target what you need): " + ", ".join(resources) + more + ".")
    if missing and (on_path or commands):
        out.append("Not found (do not improvise around them: surface it): " + ", ".join(missing[:25]) + ("…" if len(missing) > 25 else "") + ".")
    return "\n".join(out)


def forget(eng_dir: Path) -> None:
    """Drop the engagement's cached section, so that the next `tooling` reads the pod as it is."""
    with contextlib.suppress(OSError):
        (Path(eng_dir) / CACHE_NAME).unlink(missing_ok=True)


def tooling(eng_dir: Path, exec_service, *, container: str = "") -> str:
    """The `# Pod tooling` section of an engagement, cached for a day and for one container, until `forget`. "", logged
    and not cached, when the pod cannot be asked."""
    cache = Path(eng_dir) / CACHE_NAME
    try:
        if cache.exists() and time.time() - cache.stat().st_mtime < CACHE_TTL_S:
            text = cache.read_text()
            if text.startswith(f"<!-- {container} -->"):
                return text.split("\n", 1)[1]
    except OSError:
        pass
    try:
        r = exec_service.run(probe_command(), timeout=60)
    except POD_FAILURES as e:
        log.warning("pod %s: its tooling could not be probed (%s: %s): the session gets no pod tooling section",
                    container, type(e).__name__, e)
        return ""
    text = render(r.text())
    if not text.strip():
        return ""
    try:
        cache.write_text(f"<!-- {container} -->\n{text}")
    except OSError:
        pass
    return text
