"""The tool rows read by their flags against the Exegol image's own binaries (needs Docker + the image): every
valueless short flag a tool's help lists is in its row, so a flag the row misses never swallows the host after it."""
import re

import pytest

from magi.exec.extract.specs import by_name

# How each tool prints its option list in the image (the rest: `--help`); stderr is read too.
HELP = {"nc": "nc -h", "ncat": "ncat -h", "netcat": "netcat -h", "socat": "socat -h", "curl": "curl --help all",
        "ssh": "ssh", "scp": "scp", "sftp": "sftp", "ping": "ping -h", "ping4": "ping4 -h", "ping6": "ping6 -h",
        "nmap": "nmap -h", "masscan": "masscan --nmap", "dig": "dig -h", "host": "host", "arping": "arping --help",
        "ip": "ip -h"}

# A usage cluster: `[-46Aa]`, or `[ -0aAbd ]` (a spaced one holds a digit or a capital, so `[ -force ]` is no cluster).
_CLUSTER = re.compile(r"\[-([A-Za-z0-9#?]+)\]|\[\s+-([A-Za-z0-9#?]*[0-9A-Z][A-Za-z0-9#?]*)\s+\]")
_NAME = re.compile(r"(--?)([A-Za-z0-9#?][\w#?.-]*)")


def _segment(seg: str) -> tuple[set[str], set[str]]:
    """(valueless, valued) short options of an option segment; valueless where the names end at two spaces, a
    colon, a tab or the end, or the value is optional and joined (`--password[=name]`)."""
    s = seg.lstrip(" \t{[")
    shorts: list[str] = []
    i, optional, attached = 0, False, False
    while (m := _NAME.match(s, i)) is not None:
        dash, name = m.groups()
        i = m.end()
        if dash == "-":
            if len(name) != 1:
                return set(), set()                    # -sV, -nv, -lf<file>: a multi-letter option
            shorts.append(name)
            rest_of_name = re.match(r"\[[a-z-]+\]", s[i:])   # -V[ersion], -d[ddd]
            if rest_of_name:
                i += rest_of_name.end()
        if s.startswith("[=", i):
            optional = True
            i = s.find("]", i) + 1 or len(s)
        elif s[i:i + 1] in ("=", "<"):                 # --rsh=COMMAND, -T<0-5>
            attached = True
            end = re.search(r",\s|\s", s[i:])
            i = i + end.start() if end else len(s)
        sep = re.match(r"(?:\s*[,/|;]\s*|\s{2,}(?=--))", s[i:])
        if sep is None or not _NAME.match(s, i + sep.end()):
            break
        i += sep.end()
    if not shorts:
        return set(), set()
    rest = s[i:]
    valueless = not attached and (optional or rest == "" or rest[:2] in ("  ", " \t") or rest[:1] in (":", "\t")
                                  or rest.strip() in ("", "}", "]", "|"))
    return (set(shorts), set()) if valueless else (set(), set(shorts))


def help_flags(text: str) -> set[str]:
    """The valueless short options a help text lists: usage clusters, and option segments (lines or ` | ` pieces
    starting with `-`) not also listed with a value."""
    cluster: set[str] = set()
    valueless: set[str] = set()
    valued: set[str] = set()
    for line in text.splitlines():
        for m in _CLUSTER.finditer(line):
            cluster |= set(m.group(1) or m.group(2))
        for part in re.split(r"\s\|\s", re.sub(r"^\s*\w+\s*:=\s*\{", "", line)):
            if part.lstrip(" \t{[").startswith("-"):
                a, b = _segment(part)
                valueless |= a
                valued |= b
    return cluster | (valueless - valued)


@pytest.fixture(scope="module")
def box(docker_client, exegol_image):
    c = docker_client.containers.run(exegol_image, entrypoint=["sleep", "infinity"], detach=True, name="magi-test-net-flags",
                                     labels={"source": "magi-test"}, auto_remove=True, init=True)
    yield c
    c.remove(force=True)


def test_every_valueless_short_flag_a_tool_read_by_its_flags_lists_is_in_its_row(box):
    """A flag a `by: flags` row lacks would take the host after it as its value. An option whose value stands in
    its own word (`-pSECRET`) counts as listed: it takes no next word either."""
    missing: dict[str, set[str]] = {}
    checked: set[str] = set()
    for tool, row in sorted(by_name().items()):
        if row.by != "flags" or box.exec_run(["sh", "-c", f"command -v {tool}"]).exit_code != 0:
            continue
        out = box.exec_run(["sh", "-c", f"{HELP.get(tool, f'{tool} --help')} 2>&1 </dev/null"]).output
        checked.add(tool)
        alone = row.reads[1] | {o for o, slot in row.reads[0].items() if slot.value == "joined"}
        if lacks := {f for f in help_flags(out.decode(errors="replace")) if f"-{f}" not in alone}:
            missing[tool] = lacks
    assert {"curl", "wget", "ssh", "nc", "nmap"} <= checked, checked
    assert not missing, f"valueless flags the image lists but the rows lack: {missing}"
