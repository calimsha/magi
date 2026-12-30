"""Whom a pod's gateway asks for a name behind a VPN (`docker/gateway/keeper.py::Keeper.answer`, ADR-0071), with two
stand-ins for its resolvers and a pod that asks over UDP and over TCP. The real `dnsmasq` is tried by the operator."""
from __future__ import annotations

import asyncio
import contextlib
import os
import socket
from collections.abc import Callable
from typing import Self

import pytest
from fixtures.gateway_keeper import keeper
from test_gateway_keeper import rules

NOERROR, SERVFAIL, NXDOMAIN, REFUSED = 0, 2, 3, 5
SILENT = None
HOWS = pytest.mark.parametrize("how", ["udp", "tcp"])
FAILS = [NXDOMAIN, SERVFAIL, REFUSED, SILENT]
type Said = tuple[int, str | None] | int | None                 # a code with an address, a code alone, silence


class Resolver:
    """A stand-in for one `dnsmasq`: `says` gives what it answers to a name, `after` seconds later. It logs an answer,
    as `dnsmasq` does, before it sends it."""

    def __init__(self, says: Callable[[str], Said], after: float = 0) -> None:
        self.says, self.after, self.asked = says, after, []
        self.log, self.log_end = os.pipe()
        os.set_blocking(self.log, False)
        self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

    async def start(self) -> None:
        self.tcp = await asyncio.start_server(self._connection, "127.0.7.1", 0)     # where no client of a test has a port
        self.at = self.tcp.sockets[0].getsockname()
        self.udp.bind(self.at)
        self.udp.setblocking(False)
        asyncio.get_running_loop().add_reader(self.udp, self._datagram)

    def close(self) -> None:
        asyncio.get_running_loop().remove_reader(self.udp)
        self.tcp.close()
        self.udp.close()
        os.close(self.log)
        os.close(self.log_end)

    def _answer(self, packet: bytes) -> bytes | None:
        labels, at = [], 12
        while size := packet[at]:
            labels.append(packet[at + 1:at + 1 + size].decode())
            at += 1 + size
        name = ".".join(labels)
        self.asked.append(name)
        if (said := self.says(name)) is None:
            return None
        code, address = said if isinstance(said, tuple) else (said, None)
        if address:
            n = f"dnsmasq[7]: {len(self.asked)} 127.0.0.1/9"
            os.write(self.log_end, f"{n} query[A] {name} from 127.0.0.1\n{n} reply {name} is {address}\n".encode())
        record = b"\xc0\x0c\0\1\0\1\0\0\0\x3c\0\4" + socket.inet_aton(address) if address else b""
        return packet[:2] + bytes([0x81, 0x80 | code]) + b"\0\1\0" + bytes([bool(address)]) + bytes(4) + packet[12:at + 5] + record

    def _datagram(self) -> None:
        packet, peer = self.udp.recvfrom(4096)
        if answer := self._answer(packet):
            def send() -> None:
                with contextlib.suppress(OSError):
                    self.udp.sendto(answer, peer)
            asyncio.get_running_loop().call_later(self.after, send)

    async def _connection(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        with contextlib.suppress(EOFError, OSError):
            while True:
                if answer := self._answer(await keeper.message(reader)):
                    await asyncio.sleep(self.after)
                    writer.write(keeper.framed(answer))


class Pod:
    """A pod before a keeper whose public and client's resolver are `public` and `client`; `kernel` holds what `nft`
    was given, `faults` what ended the gateway."""

    def __init__(self, monkeypatch, public: Resolver, client: Resolver, **changed) -> None:
        self.monkeypatch, self.public, self.client, self.kernel, self.faults = monkeypatch, public, client, [], []
        self.k = k = object.__new__(keeper.Keeper)
        k.table, k.at_work = keeper.Table(rules(**changed)), set()
        k.table.touched.clear()                             # as `load` leaves it
        k.logs = {r.log: keeper.Answers() for r in (public, client)}
        monkeypatch.setattr(keeper, "nft", self.kernel.append)

    async def __aenter__(self) -> Self:
        loop = asyncio.get_running_loop()
        loop.set_exception_handler(lambda _, context: self.faults.append(context.get("exception")))
        for r in (self.public, self.client):
            await r.start()
        self.monkeypatch.setattr(keeper, "RESOLVERS", {keeper.PUBLIC: self.public.at, keeper.CLIENT: self.client.at})
        self.k.front = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.k.front.bind(("127.0.0.1", 0))
        self.k.front.setblocking(False)
        loop.add_reader(self.k.front, self.k.from_pod)
        self.tcp = await asyncio.start_server(self.k.over_tcp, "127.0.0.1", 0)
        return self

    async def __aexit__(self, *_) -> None:
        self.tcp.close()
        asyncio.get_running_loop().remove_reader(self.k.front)
        self.k.front.close()
        for r in (self.public, self.client):
            r.close()

    async def asks(self, how: str, name: str, within: float = 5, ident: int = 7) -> tuple[int, str | None] | None:
        """The code and the address the pod is answered, None for no answer."""
        packet = ident.to_bytes(2) + keeper.question(name)[2:]
        answer = await self.sends(how, packet, within)
        if not answer:
            return None
        assert int.from_bytes(answer[:2]) == ident
        return answer[3] & 15, socket.inet_ntoa(answer[-4:]) if answer[7] else None

    async def sends(self, how: str, packet: bytes, within: float = 5) -> bytes | None:
        with contextlib.suppress(TimeoutError, EOFError):
            async with asyncio.timeout(within):
                if how == "tcp":
                    reader, writer = await asyncio.open_connection(*self.tcp.sockets[0].getsockname())
                    with contextlib.closing(writer):
                        writer.write(keeper.framed(packet))
                        return await keeper.message(reader)
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                    s.setblocking(False)
                    s.connect(self.k.front.getsockname())
                    s.send(packet)
                    return await asyncio.get_running_loop().sock_recv(s, 4096)
        return None


@pytest.fixture
def short(monkeypatch):
    """Each wait of the keeper a tenth of its length."""
    for name in ("FIRST", "SECOND", "ALONE"):
        monkeypatch.setattr(keeper, name, getattr(keeper, name) / 10)


def always(said: Said) -> Resolver:
    return Resolver(lambda _: said)


OUTSIDE, INSIDE = (NOERROR, "198.51.100.80"), (NOERROR, "10.10.0.80")


@pytest.mark.security
@HOWS
@pytest.mark.parametrize("client", [INSIDE, NOERROR, *FAILS])
def test_s7_a_name_of_the_inside_never_reaches_the_public_servers_whatever_the_clients_says(monkeypatch, short, how, client):
    async def go():
        async with Pod(monkeypatch, always(OUTSIDE), always(client)) as pod:
            names = ["dc01.corp.acme.com", "corp.acme.com", "DC01.Corp.ACME.com", "fs01.corp.local", "dc01", "4.3.2.10.in-addr.arpa"]
            told = await asyncio.gather(*(pod.asks(how, name, 1) for name in names))
            assert told == [client if isinstance(client, tuple) or client is None else (client, None)] * len(names)
            assert pod.public.asked == [] and sorted(pod.client.asked) == sorted(names)
    asyncio.run(go())


@pytest.mark.security
@HOWS
@pytest.mark.parametrize("client", [INSIDE, NOERROR, *FAILS])
def test_s7_a_name_under_a_domain_the_world_has_too_goes_outside_after_no_such_name_alone(monkeypatch, short, how, client):
    async def go():
        async with Pod(monkeypatch, always(OUTSIDE), always(client)) as pod:
            told = await pod.asks(how, "shop.acme.com", 1)
            assert pod.client.asked == ["shop.acme.com"]
            assert pod.public.asked == (["shop.acme.com"] if client == NXDOMAIN else [])
            assert told == (OUTSIDE if client == NXDOMAIN else client if isinstance(client, tuple) or client is None else (client, None))
    asyncio.run(go())


@pytest.mark.security
def test_s7_a_packet_that_is_not_one_question_is_put_to_nobody(monkeypatch, short):
    """A second question could name the inside where the first one does not."""
    async def go():
        async with Pod(monkeypatch, always(OUTSIDE), always(INSIDE)) as pod:
            asked, inside = keeper.question("www.acme.org"), keeper.question("dc01.corp.acme.com")
            two = asked[:4] + b"\0\2" + asked[6:10] + b"\0\0" + asked[12:-11] + inside[12:-11]
            pointed = asked[:12] + b"\xc0\x0c" + bytes(200)       # read as a label, the pointer would end within the packet
            assert [await pod.sends("udp", packet, 0.2) for packet in (two, pointed, asked[:14], b"", b"\0" * 12)] == [None] * 5
            assert pod.public.asked == pod.client.asked == [] == pod.faults
    asyncio.run(go())


@pytest.mark.security
@HOWS
def test_s6_an_address_the_clients_server_alone_gave_is_in_the_sets_before_the_pod_has_it(monkeypatch, how):
    async def go():
        async with Pod(monkeypatch, always(NXDOMAIN), always(OUTSIDE), names={"*.acme.org": "whole"}) as pod:
            assert await pod.asks(how, "intra.acme.org") == OUTSIDE
            assert [f"add element inet gw open {{ {OUTSIDE[1]} }}" in text for text in pod.kernel] == [True]
    asyncio.run(go())


@pytest.mark.security
@HOWS
def test_s6_an_address_the_kernel_did_not_take_is_not_answered_and_ends_the_gateway(monkeypatch, how):
    def refuses(_):
        raise RuntimeError("no")

    async def go():
        async with Pod(monkeypatch, always(OUTSIDE), always(INSIDE), names={"*.acme.org": "whole"}) as pod:
            monkeypatch.setattr(keeper, "nft", refuses)
            assert await pod.asks(how, "www.acme.org", 0.3) is None
            assert [type(fault) for fault in pod.faults] == [RuntimeError]
    asyncio.run(go())


@HOWS
@pytest.mark.parametrize("public", [OUTSIDE, NOERROR, *FAILS])
def test_any_other_name_is_asked_outside_first_and_at_the_clients_where_that_gives_none(monkeypatch, short, how, public):
    """An empty answer says that the name exists, and goes nowhere else."""
    async def go():
        async with Pod(monkeypatch, always(public), always(INSIDE)) as pod:
            sound = public == OUTSIDE or public == NOERROR
            assert await pod.asks(how, "www.acme.org", 1) == (public if public == OUTSIDE else (NOERROR, None) if sound else INSIDE)
            assert pod.public.asked == ["www.acme.org"] and pod.client.asked == ([] if sound else ["www.acme.org"])
    asyncio.run(go())


@HOWS
@pytest.mark.parametrize(("name", "public", "client", "told"), [
    ("www.acme.org", REFUSED, NXDOMAIN, (REFUSED, None)), ("www.acme.org", NXDOMAIN, SILENT, (NXDOMAIN, None)),
    ("shop.acme.com", REFUSED, NXDOMAIN, (REFUSED, None)),
    # a public server that is slow to find a name is no word that there is none
    ("www.acme.org", SILENT, NXDOMAIN, None), ("shop.acme.com", SILENT, NXDOMAIN, None), ("www.acme.org", SILENT, SILENT, None)])
def test_where_neither_has_the_name_the_public_servers_word_is_told_and_their_silence_is_none(monkeypatch, short, how, name, public, client, told):
    async def go():
        async with Pod(monkeypatch, always(public), always(client)) as pod:
            assert await pod.asks(how, name, 0.6) == told
    asyncio.run(go())


def test_the_first_servers_answer_that_comes_after_its_wait_reaches_nobody(monkeypatch, short):
    async def go():
        late = Resolver(lambda _: OUTSIDE, after=keeper.FIRST + 0.1)
        async with Pod(monkeypatch, late, always(INSIDE)) as pod:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.connect(pod.k.front.getsockname())
                s.send(keeper.question("www.acme.org"))
                await asyncio.sleep(keeper.FIRST + 0.3)
                s.setblocking(False)
                assert s.recv(4096).endswith(socket.inet_aton(INSIDE[1]))
                with pytest.raises(BlockingIOError):
                    s.recv(4096)
            assert not pod.k.at_work and not pod.faults
    asyncio.run(go())


@HOWS
def test_two_hundred_questions_at_once_get_each_its_own_answer(monkeypatch, how):
    async def go():
        async def one(n: int) -> bool:
            told = await pod.asks(how, f"h{n}.acme.org", ident=n % 3)
            return told == (NOERROR, f"{'198.51.100' if n % 2 else '10.10.0'}.{n}")
        public = Resolver(lambda name: (NOERROR, f"198.51.100.{n}") if (n := int(name[1:].partition(".")[0])) % 2 else NXDOMAIN)
        client = Resolver(lambda name: (NOERROR, f"10.10.0.{name[1:].partition('.')[0]}"))
        async with Pod(monkeypatch, public, client) as pod:
            assert await asyncio.gather(*map(one, range(200))) == [True] * 200
            assert len(public.asked) == 200 and len(client.asked) == 100
    asyncio.run(go())


def test_the_questions_of_one_connection_are_answered_one_after_the_other_each_by_its_own_name(monkeypatch):
    async def go():
        async with Pod(monkeypatch, always(OUTSIDE), always(INSIDE)) as pod:
            reader, writer = await asyncio.open_connection(*pod.tcp.sockets[0].getsockname())
            names = ["www.acme.org", "dc01.corp.acme.com", "pypi.org"]
            writer.write(b"".join(keeper.framed(keeper.question(name)) for name in names))
            told = [socket.inet_ntoa((await keeper.message(reader))[-4:]) for _ in names]
            assert told == [OUTSIDE[1], INSIDE[1], OUTSIDE[1]]
            writer.close()
    asyncio.run(go())


def test_a_question_past_the_most_at_work_is_dropped(monkeypatch, short):
    monkeypatch.setattr(keeper, "QUESTIONS", 3)

    async def go():
        slow = Resolver(lambda _: OUTSIDE, after=0.1)
        async with Pod(monkeypatch, slow, always(INSIDE)) as pod:
            told = await asyncio.gather(*(pod.asks("udp", f"h{n}.acme.org", 0.5) for n in range(5)))
            assert sorted(map(str, told)) == sorted(map(str, [OUTSIDE] * 3 + [None] * 2)) and len(slow.asked) == 3
            assert await pod.asks("udp", "again.acme.org") == OUTSIDE
    asyncio.run(go())


@HOWS
@pytest.mark.parametrize("said", [OUTSIDE, NXDOMAIN])
def test_without_a_vpn_one_resolver_answers_for_every_name(monkeypatch, how, said):
    async def go():
        async with Pod(monkeypatch, always(said), always(INSIDE), vpn=None, resolvers=[], inside=[], both=[]) as pod:
            for name in ("www.acme.org", "dc01", "fs01.corp.local", "4.3.2.10.in-addr.arpa"):
                assert await pod.asks(how, name) == (said if said == OUTSIDE else (NXDOMAIN, None))
            assert pod.client.asked == []
    asyncio.run(go())


@pytest.mark.security
def test_s7_the_narrower_rule_decides_and_one_label_is_the_insides():
    r = rules(inside=["*.corp.acme.com", "*.local"], both=["*.acme.com", "*.lab.corp.acme.com"])
    alone, first, last = (keeper.CLIENT,), (keeper.CLIENT, keeper.PUBLIC), (keeper.PUBLIC, keeper.CLIENT)
    assert {name: keeper.whom(r, name) for name in ("corp.acme.com", "acme.com", "x.lab.corp.acme.com", "notacme.com", "local", "wpad", "")} == {
        "corp.acme.com": alone, "acme.com": first, "x.lab.corp.acme.com": first, "notacme.com": last, "local": alone, "wpad": alone, "": last}


def test_the_public_servers_and_their_way_stand_before_the_tunnel_starts_and_go_with_the_vpn(monkeypatch, tmp_path):
    """Caught: a tunnel that takes the default route has the client's network see, and drop, the public questions."""
    done = []
    k = object.__new__(keeper.Keeper)
    k.table, k.net, k.outward = keeper.Table(keeper.no_rules("record")), keeper.Net("10.213.0.3", "10.213.0.2", "eth1", "eth0"), ["via", "172.30.0.1", "dev", "eth0"]
    k.own_servers, k.running, k.known, k.tell, k.ask = ["127.0.0.11"], {}, {}, lambda: None, lambda: None
    k.carry = lambda name, _auth: done.append(("tunnel", name))
    monkeypatch.setattr(keeper, "nft", lambda _: "")
    monkeypatch.setattr(keeper, "RUN", tmp_path)
    monkeypatch.setattr(keeper, "ip", lambda *words: done.append(words))
    asyncio.run(k.load(rules(resolvers=["1.1.1.1", "8.8.8.8"])))
    assert done == [*(("route", "replace", a, "via", "172.30.0.1", "dev", "eth0") for a in ("1.1.1.1", "8.8.8.8")), ("tunnel", "lab.ovpn")]
    assert (tmp_path / keeper.PUBLIC).read_text() == "server=1.1.1.1\nserver=8.8.8.8\n"
    asyncio.run(k.load(rules(vpn=None, resolvers=[], inside=[], both=[])))
    assert (tmp_path / keeper.PUBLIC).read_text() == "server=127.0.0.11\n"


def test_while_a_tunnel_starts_again_the_insides_names_have_no_server(monkeypatch, tmp_path):
    """Caught: the address the VPN pushed is asked for them by the outer interface, where it is somebody else or nobody."""
    lines = ("PUSH: Received control message: 'PUSH_REPLY,dhcp-option DNS 10.99.0.1'", "Initialization Sequence Completed",
             "SIGUSR1[soft,ping-restart] received, process restarting")
    (tmp_path / "openvpn").write_text("#!/bin/sh\n" + "".join(f'echo "{line}"\n' for line in lines))
    (tmp_path / "openvpn").chmod(0o755)
    monkeypatch.setenv("PATH", f"{tmp_path}:{os.environ['PATH']}")
    monkeypatch.setattr(keeper, "RUN", tmp_path)
    k, servers = object.__new__(keeper.Keeper), []
    k.vpn, k.upstreams = {"state": "down", "dev": "", "dns": []}, lambda resolver, given: servers.append((resolver, list(given)))
    asyncio.run(k.openvpn({}, "lab.ovpn", None))
    assert servers == [(keeper.CLIENT, ["10.99.0.1"]), (keeper.CLIENT, [])] and k.vpn["state"] == "down"
