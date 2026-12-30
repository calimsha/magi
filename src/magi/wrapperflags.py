"""The `exegol exec` arguments a pod may be created with: the wrapper's flags, the capabilities and the published ports.

These are allowlists, for an engagement's `pod` and for harness.yaml's `pods.wrapper_default_args`: what they do not
name is refused, since it could open the host to the pod. `docs/architecture/pods.md` tells what each setting takes."""
from __future__ import annotations

import re
from collections.abc import Callable, Mapping, Sequence

# The flags left out open the host to the pod (volumes, devices, privileged, workspace mounts, hosts files, the desktop)
# or have a pod field of their own (the network mode, capabilities, VPN files).
WRAPPER_VALUE_FLAGS = frozenset({"-e", "--env", "--comment", "--hostname", "-P", "--profile", "-p", "--port", "-s", "--shell",
                                 "--log-method", "-SP", "--sentinel-profile", "--sentinel-strategy", "--arch"})
WRAPPER_BOOL_FLAGS = frozenset({"-l", "--log", "--no-log", "--log-compress", "--no-log-compress", "-S", "--sentinel",
                                "--no-sentinel", "--no-gui", "--no-my-resources", "--no-exegol-resources",
                                "--share-timezone", "--no-share-timezone", "--no-privileged", "--no-desktop", "--offline",
                                "-v", "-vv", "-vvv", "-q"})
# These act inside the container's own namespaces; others, such as SYS_ADMIN or DAC_READ_SEARCH, reach the host's kernel
# or its files.
POD_CAPS = frozenset({"NET_ADMIN", "NET_RAW", "NET_BIND_SERVICE", "NET_BROADCAST", "SYS_PTRACE"})
# The wrapper's `-p`/`--port` value: [<host_ipv4>:]<host_port>[-<end>][:<container_port>[-<end>]][:<proto>]
PORT_SPEC = re.compile(r"(?:(?P<ip>\d{1,3}(?:\.\d{1,3}){3}):)?(?P<h0>\d{1,5})(?:-(?P<h1>\d{1,5}))?"
                       r"(?::(?P<c0>\d{1,5})(?:-(?P<c1>\d{1,5}))?)?(?::(?P<proto>tcp|udp|sctp))?", re.ASCII)


def caps_refused(caps: Sequence[str]) -> list[str]:
    """The capabilities in `caps` outside POD_CAPS, read as Docker reads them: in any case, with `CAP_` or without."""
    return [str(c) for c in caps if str(c).upper().removeprefix("CAP_") not in POD_CAPS]


def ports_refused(ports: Sequence[str]) -> list[str]:
    """The entries of `ports` that are malformed or name a host interface: a pod publishes on the wrapper's default
    address alone."""
    return [str(p) for p in ports if not _publishable(str(p))]


def _publishable(spec: str) -> bool:
    m = PORT_SPEC.fullmatch(spec)
    if m is None or m["ip"] is not None:
        return False
    return all(first is None or 1 <= int(first) <= int(last or first) <= 65535
               for first, last in ((m["h0"], m["h1"]), (m["c0"], m["c1"])))


def _port_ok(value: str) -> bool:
    return not ports_refused([value])


def _cap_ok(value: str) -> bool:
    return not caps_refused([value])


# the value flags whose value passes a check of its own
_PORT_CHECKS: dict[str, Callable[[str], bool]] = {"-p": _port_ok, "--port": _port_ok}


def _refused(args: Sequence[str], checked: Mapping[str, Callable[[str], bool]]) -> list[str]:
    """The tokens of `args` that are no allowed flag with its value. `checked` gives a value flag the test its value
    must pass, and allows a flag that the lists above lack."""
    bad: list[str] = []
    i = 0
    while i < len(args):
        a = str(args[i])
        flag, eq, value = a.partition("=")
        if flag in WRAPPER_VALUE_FLAGS or flag in checked:
            if not eq:
                nxt = str(args[i + 1]) if i + 1 < len(args) else None
                if nxt is None or nxt.startswith("-"):
                    bad.append(a)                      # its value is missing or is itself a flag
                    i += 1
                    continue
                value, i = nxt, i + 1
            if flag in checked and not checked[flag](value):
                bad += [a] if eq else [a, value]
        elif a not in WRAPPER_BOOL_FLAGS:              # a bare word too: it would name the container or the image
            bad.append(a)
        i += 1
    return bad


def wrapper_args_refused(args: Sequence[str]) -> list[str]:
    """The tokens of a pod's `wrapper_args` that may not pass to `exegol exec`."""
    return _refused(args, _PORT_CHECKS)


def default_args_refused(args: Sequence[str]) -> list[str]:
    """The tokens of harness.yaml's `pods.wrapper_default_args` that may not pass to `exegol exec`. `--cap` is taken and
    checked here, since these arguments do not go through a pod's `caps`."""
    return _refused(args, {**_PORT_CHECKS, "--cap": _cap_ok})
