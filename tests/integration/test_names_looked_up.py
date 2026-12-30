"""The pipelines that look names up, with the pod image's own dnsx, dig and jq (needs Docker + the image): a container with no
network, and a DNS server of the test's on the four public addresses. The unit suite's stand-ins say what these tools were
seen to do: dnsx prints no line for a name whose server refuses or fails, and none for any name with `-wd` and `-json`."""
import json

import pytest
from fixtures.scope import scope_check

from magi.engagement.models import ScanPolicy
from magi.exec.pipelines import RESOLVERS, Built, Plan, Policy, Seed, load_pipelines, plan, resolve_seed
from magi.exec.service import ExecService
from magi.state import rows as RW

KEY = "v=DKIM1; k=rsa; p=" + "M" * 1500                     # more than a datagram takes: dig asks again over TCP
# every name that exists, with its records by type; any other of `wild.test` has an address too, and the servers of the domains
# in CODES give none for theirs, the one below a sound domain among them
SERVER = r'''
import socket, socketserver, struct, threading
A, MX, TXT, AAAA = 1, 15, 16, 28
HELD = {"acme.test": {MX: ["10 mx.acme.test"], TXT: ["v=spf1 include:_spf.mailer.test ~all", "site=1"]}, "_dmarc.acme.test": {TXT: ["v=DMARC1; p=none"]},
        "news.eu.acme.test": {}, "_dmarc.eu.acme.test": {TXT: ["v=DMARC1; p=reject; psd=n"]},
        "s1._domainkey.acme.test": {TXT: ["%s"]}, "www.acme.test": {A: ["192.0.2.10"]}, "mail.acme.test": {A: ["192.0.2.11"]},
        "wild.test": {}, "www.wild.test": {A: ["192.0.2.20"]}, "vpn.wild.test": {A: ["192.0.2.21"]}, "six.test": {}, "www.six.test": {AAAA: ["2001:db8::6"]}}
CODES = {"corp.acme.test": 5, "refused.test": 5, "fails.test": 2}

def data(kind, said):
    if kind in (A, AAAA):
        return socket.inet_pton(socket.AF_INET if kind == A else socket.AF_INET6, said)
    if kind == MX:
        rank, host = said.split()
        return struct.pack(">H", int(rank)) + b"".join(bytes([len(x)]) + x.encode() for x in host.split(".")) + b"\0"
    return b"".join(bytes([len(part)]) + part.encode() for part in (said[i:i + 255] for i in range(0, len(said), 255)))

def reply(packet, most=65535):
    labels, at = [], 12
    while size := packet[at]:
        labels.append(packet[at + 1:at + 1 + size].decode().lower())
        at += size + 1
    name, kind = ".".join(labels), struct.unpack(">H", packet[at + 1:at + 3])[0]
    code = next((c for zone, c in CODES.items() if name == zone or name.endswith("." + zone)), 0)
    held = HELD.get(name, {A: ["192.0.2.99"]} if name.endswith(".wild.test") else None)
    records = [b"\xc0\x0c" + struct.pack(">HHIH", kind, 1, 60, len(d)) + d for d in (data(kind, x) for x in (held or {}).get(kind, ()))]
    answer = b"" if code else b"".join(records)
    cut = len(answer) > most
    flags = 0x8180 | (code or (3 if held is None else 0)) | (0x200 if cut else 0)
    return packet[:2] + struct.pack(">5H", flags, 1, 0 if cut or code else len(records), 0, 0) + packet[12:at + 5] + (b"" if cut else answer)

class Datagram(socketserver.BaseRequestHandler):
    def handle(self):
        self.request[1].sendto(reply(self.request[0], 1100), self.client_address)

class Connection(socketserver.StreamRequestHandler):
    def handle(self):
        answer = reply(self.rfile.read(int.from_bytes(self.rfile.read(2))))
        self.wfile.write(len(answer).to_bytes(2) + answer)

for address in "%s".split(","):
    for server, handler in ((socketserver.ThreadingUDPServer, Datagram), (socketserver.ThreadingTCPServer, Connection)):
        threading.Thread(target=server((address, 53), handler).serve_forever).start()
print("up", flush=True)
''' % (KEY, RESOLVERS)


class Pod:
    def __init__(self, svc: ExecService) -> None:
        self.svc = svc

    def sh(self, script: str, *args: str, stdin: str = "") -> str:
        code, out, err = self.svc.sh(script, args=list(args), stdin=stdin.encode())
        assert code == 0, err
        return out

    def write(self, path: str, text: str) -> None:
        self.sh('mkdir -p "$(dirname "$1")" && cat > "$1"', path, stdin=text)

    def runs(self, name: str, seed: Seed | str, built: Built, *scope: str, **scan) -> tuple[int | None, Plan]:
        """Runs pipeline `name` as the harness makes it: (exit code, the run)."""
        sc = scope_check(*scope, names="public")
        seed = resolve_seed(sc, seed) if isinstance(seed, str) else seed
        run = plan(load_pipelines()[name], seed, built, sc, Policy(ScanPolicy(dns_qps=1000, **scan)))
        for path, text in run.files.items():
            self.write(path, text)
        ended = self.svc.job_wait(self.svc.job_start(run.command), 600)
        assert ended.status == "done", ended.stderr
        return ended.exit_code, run

    def lines(self, run: Plan, file: str) -> list[dict]:
        return [json.loads(line) for line in self.sh('cat "$1"', f"{run.out}/{file}").splitlines()]

    def table(self, run: Plan, file: str) -> dict[str, tuple[str, str]]:
        header, *rows = (line.split("\t") for line in self.sh('cat "$1"', f"{run.out}/{file}").splitlines())
        assert header == ["host", "answered", "unanswered"]
        return {host: (answered, why) for host, answered, why in rows}


@pytest.fixture(scope="module")
def pod(docker_client, exegol_image):
    box = docker_client.containers.run(exegol_image, entrypoint=["sleep", "infinity"], detach=True, name="magi-test-names", network_mode="none",
                                       cap_add=["NET_ADMIN"], labels={"source": "magi-test"}, auto_remove=True, init=True)
    try:
        made = Pod(ExecService(box.name, client=docker_client))
        made.sh('for a in $(echo "$1" | tr , " "); do ip addr add "$a/32" dev lo; done; ip link set lo up', RESOLVERS)
        made.write("/workspace/dns.py", SERVER)
        box.exec_run(["sh", "-c", "python3 /workspace/dns.py > /workspace/dns.log 2>&1"], detach=True)
        made.sh("for i in $(seq 50); do grep -q up /workspace/dns.log && exit 0; sleep 0.2; done; cat /workspace/dns.log >&2; exit 1")
        yield made
    finally:
        box.remove(force=True)


def test_a_name_nobody_answers_for_is_told_from_one_that_does_not_exist(pod):
    names = tuple(f"{n}.test" for n in ("www.acme", "gone.acme", "dc.corp.acme", "www.refused", "www.fails", "www.nowhere"))
    code, run = pod.runs("ext-resolve", Seed("hosts", RW.HOSTS, members=frozenset(names)), Built(names), *(f"host {n}" for n in names))
    assert (code, [line["host"] for line in pod.lines(run, "dnsx.json")]) == (0, ["www.acme.test"])
    assert pod.table(run, "answers.tsv") == {
        "www.acme.test": ("resolvers", ""), "gone.acme.test": ("resolvers", ""), "dc.corp.acme.test": ("", "resolvers (REFUSED)"),
        "www.refused.test": ("", "resolvers (REFUSED)"), "www.fails.test": ("", "resolvers (SERVFAIL)"),
        "www.nowhere.test": ("resolvers", "nowhere.test (1.1.1.1 knows no such domain)")}


@pytest.mark.parametrize(("domain", "found"), [("acme.test", {"www.acme.test", "mail.acme.test"}), ("wild.test", {"www.wild.test", "vpn.wild.test"}),
                                               ("six.test", {"www.six.test"})])
def test_name_guessing_records_the_names_that_exist_and_no_answer_of_a_wildcard(pod, domain, found):
    """`six.test` answers over IPv6 alone, and dnsx's filter for a wildcard prints no such name."""
    code, run = pod.runs("ext-brute", f"*.{domain}", Built((f"www.{domain}",)), f"domain *.{domain}", brute_force="permutations")
    assert code == 0 and {line["host"] for line in pod.lines(run, "curated.json")} == found
    assert f"www.{domain}" in {line["host"] for line in pod.lines(run, "permutations.json")} <= found


def test_name_guessing_under_a_domain_whose_server_refuses_fails_and_says_so(pod):
    code, run = pod.runs("ext-brute", "*.refused.test", Built(()), "domain *.refused.test", brute_force="curated")
    assert (code, pod.table(run, "answers.tsv")) == (1, {"refused.test": ("", "resolvers (REFUSED)")})


def test_the_mail_records_of_a_domain_are_read_as_dig_prints_them(pod):
    code, run = pod.runs("ext-mail", "*.acme.test", Built(("acme.test", "s1._domainkey.acme.test")), "domain *.acme.test")
    [said] = pod.lines(run, "mail.json")
    assert (code, said["mx"], said["spf"], said["dmarc"]) == (0, ["10 mx.acme.test."], ["v=spf1 include:_spf.mailer.test ~all"], ["v=DMARC1; p=none"])
    assert said["dkim"] == {"s1._domainkey.acme.test": [KEY]}
    code, run = pod.runs("ext-mail", "*.news.eu.acme.test", Built(("news.eu.acme.test",)), "domain *.news.eu.acme.test")
    [said] = pod.lines(run, "mail.json")
    assert (code, said["dmarc"], said["dmarc_of"]) == (0, ["v=DMARC1; p=reject; psd=n"], "eu.acme.test")
    code, run = pod.runs("ext-mail", "*.refused.test", Built(("refused.test",)), "domain *.refused.test")
    assert pod.table(run, "mail.tsv")["refused.test"][0] == ""
