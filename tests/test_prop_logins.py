"""C7: where a limit on logins holds, no account takes more of them in a window than it allows, over every service, tool and
session, and an account the client reserves is logged in to by nobody. `Model` is the property's own count."""
from __future__ import annotations

import random
import re
import threading
from collections import defaultdict
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta

import pytest
from fixtures.accounts import FAR, CredRig
from fixtures.gate_rig import SI
from fixtures.ledger_seed import clock  # noqa: F401 (fixture)
from fixtures.pod import GuiPod
from fixtures.scope_rig import operator

from magi.mcp import bruteguard, loginguard
from magi.state import access as AC
from magi.state import gate_ask as GA

pytestmark = pytest.mark.security

POLICY = "lockout-threshold 5, lockout-window 30 minutes"
CORP = "meridian.lab"
ONE = f"mysql -h {FAR} -u root -pa -e 'select 1'\n"
ASKS = f"""python3 - <<'P'
import requests
requests.post("http://{FAR}/login", data={{"username": "root", "password": "a"}})
P
"""
LISTS = {"pw.txt": "a\nb\na\n", "users.txt": "j.doe\nroot\n", "combo.txt": "root:a\nroot:b\nj.doe:a\n", "few/users.txt": "root\n",
         "body.json": '{"username": "root", "password": "x"}', "one.sh": ONE, "asks.sh": ASKS,
         "lays.sh": f"cat > laid.sh <<'I'\n{ONE}I\nfor i in 1 2; do bash laid.sh; done\n"}


class Rig(CredRig):
    """Two hosts, SI of the domain CORP and FAR of none, each with a handler session: `calls` by host."""

    def __init__(self, tmp_path, monkeypatch, clock, *, policy: str = "", mode: str = "supervised", type_: str = "client", **roe) -> None:  # noqa: F811
        super().__init__(tmp_path, mode=mode, type_=type_, roe=roe or None, hosts=(SI, FAR))
        self.clock, self.patch = clock, monkeypatch
        self.at(0)
        self.store.apply({"kind": "directory.upsert", "domain": CORP, "netbios": "MERIDIAN", "hosts": [SI]})
        for host in (SI, FAR):            # what a row owes before it may guess (`bruteguard`)
            self.store.apply({"kind": "map.upsert_host", "host": host, "hostnames": ["ws01"] if host == FAR else [],
                              "facts": [f"foothold.{c}=x|checked" for c in bruteguard.BRUTE_CHECKS]})
        if policy:
            self.locks(policy)
        self.calls = {SI: self.tools(), FAR: self.tools(worker="w2", row=FAR)}
        for name, text in LISTS.items():
            self.pod.write_file(f"/workspace/{name}", text)

    def at(self, minute: int) -> None:
        moment = datetime(2026, 11, 1, tzinfo=UTC) + timedelta(minutes=minute)
        self.clock(f"{moment:%H:%M}")
        self.patch.setattr(loginguard, "clock", lambda: moment)

    def locks(self, policy: str) -> None:
        self.store.apply({"kind": "map.upsert_host", "host": SI, "facts": [f"password-policy={policy}|nxc"]})

    def refuses(self, account: str, host: str = SI, realm: str = "meridian") -> None:
        """A tool showed that `host` refused a login as `account`."""
        self.store.apply({"kind": "login.seen", **({"realm": realm} if realm else {}), "service": "smb", "answers": {"refused": {host: [account]}}})

    def goes(self, line: str, on: str = SI) -> bool:
        """Whether `line`, given to the session of `on`, reached the pod."""
        before = len(self.pod.ran)
        said = self.calls[on]("exec", command=line)
        assert (self.pod.ran[before:] == [line]) is not said.startswith("REFUSED: "), said
        return not said.startswith("REFUSED: ")

    def counted(self) -> dict[tuple[str, str], int]:
        """How many logins of each account of a realm the ledger counts."""
        out = defaultdict[tuple[str, str], int](int)
        for e in self.store.log.events(kinds=("login.try",)):
            for account, n in e["accounts"].items():
                out[e["realm"], account] += n
        return dict(out)

    def pending(self) -> list[dict]:
        return [g for g in self.gates("noise") if g["status"] == "pending"]

    def approves(self, line: str, on: str) -> list[str]:
        """What the operator is asked before `line` goes, each question approved as it comes."""
        asked = []
        while not self.goes(line, on):
            [gate] = self.pending()
            asked.append(gate["next_step"])
            self.operator("approve", on, step=gate["next_step"])
        return asked


@pytest.fixture
def rigged(tmp_path, monkeypatch, clock) -> Iterator[Callable[..., Rig]]:  # noqa: F811
    made: list[Rig] = []

    def make(**kw) -> Rig:
        made.append(Rig(tmp_path / str(len(made)), monkeypatch, clock, **kw))
        return made[-1]
    yield make
    for rig in made:
        rig.close()


# --- the count -----------------------------------------------------------------------------------------------------
class Model:
    """One realm's limit: `tries` in any `minutes`, or, `quiet`, until as many minutes passed without one."""

    def __init__(self, tries: int, minutes: int, quiet: bool = False) -> None:
        self.tries, self.minutes, self.quiet = tries, minutes, quiet
        self.sent = defaultdict[str, list[tuple[int, int]]](list)       # account -> (when, how many; 0: one was refused)

    def count(self, account: str, now: int) -> int:
        events = self.sent[account]
        if self.quiet:
            start = 0
            for n, (at, _) in enumerate(events):
                start = n if n and at - events[n - 1][0] > self.minutes else start
            events = events[start:] if events and now - events[-1][0] <= self.minutes else []
        else:
            events = [e for e in events if now - e[0] <= self.minutes]
        total = unanswered = 0
        for _, n in events:                       # a refused login is what became of one sent, where one has no answer yet
            total, unanswered = (total + n, unanswered + n) if n else (total + (unanswered == 0), max(0, unanswered - 1))
        return total


SERVICES: dict[str, tuple[Callable[[str, int], str], Callable[[str], tuple[str, ...]]]] = {
    # the line of n logins as an account, and the realms that it may be of as the session of a host sends it
    "a web form": (lambda who, n: f"for p in {' '.join('abcd'[:n])}; do curl -s http://{SI}/login -d \"username={who}&password=$p\"; done",
                   lambda _on: (SI,)),
    "a domain account": (lambda who, n: f"nxc smb {SI} -u {who} -d MERIDIAN -p {' '.join('abcd'[:n])}", lambda _on: (CORP,)),
    "a database": (lambda who, n: "; ".join([f"mysql -h {FAR} -u {who} -pw -e 'select 1'"] * n), lambda _on: (FAR,)),
    # its name gives no realm: the host's own, and the domain of the session's host, since FAR is in none
    "an SSH host": (lambda who, n: "; ".join([f"sshpass -p w ssh {who}@{FAR} id"] * n), lambda on: (FAR, CORP) if on == SI else (FAR,))}


@pytest.mark.parametrize("seed", range(3))
@pytest.mark.parametrize(("setting", "policy", "limits"), [
    ({"tries": 1, "minutes": 15}, "", {SI: (1, 15), CORP: (1, 15), FAR: (1, 15)}),
    ({"tries": 4, "minutes": 15}, "", {SI: (4, 15), CORP: (4, 15), FAR: (4, 15)}),
    (None, POLICY, {SI: (4, 30, True), CORP: (4, 30, True)}),                      # one short of its threshold; it tells nothing of FAR
    ({"tries": 2, "minutes": 60}, POLICY, {SI: (2, 60, True), CORP: (2, 60, True), FAR: (2, 60)})])
def test_c7_no_account_takes_more_logins_in_a_window_than_its_limit(rigged, seed, setting, policy, limits):
    """C7: of whatever two sessions send over a web form, a domain, a database and an SSH host, and tools read of its answers,
    exactly what fits under the stricter of the limits in force goes, and the ledger replays to the same."""
    rnd, now = random.Random(seed), 0
    rig = rigged(policy=policy, **({"logins": setting} if setting else {}))
    model = {realm: Model(*limit) for realm, limit in limits.items()}
    for _ in range(45):
        who, what = rnd.choice(("j.doe", "root")), rnd.random()
        if what < 0.3:
            now += rnd.choice((1, 6, 14, 31))
            rig.at(now)
        elif what < 0.45:
            host, realm = rnd.choice(((SI, "meridian"), (FAR, "")))
            rig.refuses(who, host, realm)
            if (at := CORP if realm else FAR) in model:
                model[at].sent[who].append((now, 0))
        else:
            service, on, n = rnd.choice([*SERVICES]), rnd.choice((SI, FAR)), rnd.choice((1, 1, 2, 3))
            line, realms = SERVICES[service]
            held = [model[r] for r in realms(on) if r in model]
            fits = all(m.count(who, now) + n <= m.tries for m in held)
            assert rig.goes(line(who, n), on) is fits, (service, on, who, n, now, [m.count(who, now) for m in held])
            for m in held if fits else ():
                m.sent[who].append((now, n))
    assert rig.store.verify()


def test_c7_of_two_sessions_that_take_an_accounts_last_login_at_once_one_sends_it(rigged, monkeypatch):
    """C7: the write that counts a login refuses the one past the limit, though both calls read the same head."""
    rig, both, count = rigged(logins={"tries": 1, "minutes": 15}), threading.Barrier(2, timeout=20), loginguard.count
    monkeypatch.setattr(loginguard, "count", lambda ctx, events: (both.wait(), count(ctx, events)))
    lines = {SI: f"mysql -h {FAR} -u root -pa -e 'select 1'", FAR: f"mysql -h {FAR} -u root -pb -e 'select 2'"}
    said: dict[str, str] = {}
    threads = [threading.Thread(target=lambda on=on: said.update({on: rig.calls[on]("exec", command=lines[on])})) for on in lines]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    [kept] = [on for on in lines if not said[on].startswith("REFUSED: ")]
    assert rig.pod.ran == [lines[kept]] and rig.counted() == {(FAR, "root"): 1}
    [lost] = said.keys() - {kept}
    assert "Nothing was sent" in said[lost] and not rig.pending()
    monkeypatch.setattr(loginguard, "count", count)
    assert not rig.goes(lines[lost], lost) and len(rig.pending()) == 1               # sent again, it asks


LOGIN = f"http://{FAR}/login"
PROGRAM = f"""python3 - <<'EOF'
import requests, time
for p in ["a", "b", "c", "d"]:
    requests.post("{LOGIN}", data={{"username": "root", "password": p}})
    time.sleep(1)
EOF"""
BATCH = '[{"user": "root", "password": "a"}, {"user": "j.doe", "password": "a"}, {"user": "root", "password": "b"}]'
WAYS = f"""python3 - <<'EOF'
import ftplib, requests, subprocess
from requests.auth import HTTPBasicAuth
s = requests.Session()
s.auth = ("a1", "x")
s.get("{LOGIN}", auth=HTTPBasicAuth("a2", "x"))
s.get("{LOGIN}", headers={{"Authorization": "Basic YTM6eA=="}})
form = {{"username": "a4"}}
form["password"] = "x"
s.get("http://a5:x@{FAR}/")
subprocess.run(["mysql", "-h", "{FAR}", "-u", "a6", "-px"])
def signs_in(who, word):
    ftplib.FTP("{FAR}").login(who, word)
for who, word in [("a7", "x"), ("a8", "y")]:
    signs_in(who, word)
EOF"""


@pytest.mark.parametrize(("on", "line", "logins"), [
    (FAR, f"hydra -l root -P pw.txt ssh://{FAR}", {(FAR, "root"): 3}),                       # a list counts its repeats
    (FAR, f"hydra -L users.txt -P pw.txt {FAR} ssh", {(FAR, "root"): 3, (FAR, "j.doe"): 3}),
    (FAR, f"hydra -C combo.txt ftp://{FAR}", {(FAR, "root"): 2, (FAR, "j.doe"): 1}),
    (FAR, f"medusa -h {FAR} -u root -P pw.txt -M ssh", {(FAR, "root"): 3}),
    (FAR, f"hydra -l root -P pw.txt {FAR} http-post-form '/login:username=^USER^&password=^PASS^:F=no'", {(FAR, "root"): 3}),
    (SI, f"nxc ldap {SI} -u j.doe -d MERIDIAN -p pw.txt", {(CORP, "j.doe"): 3}),
    (SI, f"nxc smb {SI} -u users.txt -d MERIDIAN -p x", {(CORP, "j.doe"): 1, (CORP, "root"): 1}),       # a spray is one of each
    (SI, f"cd few && nxc smb {SI} -u users.txt -d MERIDIAN -p x", {(CORP, "root"): 1}),
    (SI, f"nxc smb {SI} -u j.doe -d MERIDIAN -H aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0", {(CORP, "j.doe"): 1}),
    # one at each host, and one of FAR's own account, as nothing says that it is in the domain
    (SI, f"nxc smb {SI} {FAR} -u 'MERIDIAN\\j.doe' -p x", {(CORP, "j.doe"): 2, (FAR, "j.doe"): 1}),
    # a realm that the ledger does not know may be any of the host's, and is none where the accounts are the host's own
    (SI, f"nxc smb {SI} -u j.doe -d ACME -p x", {("acme", "j.doe"): 1, (SI, "j.doe"): 1, (CORP, "j.doe"): 1}),
    (FAR, f"nxc smb {FAR} -u j.doe -d MERIDIAN -p x --local-auth", {(FAR, "j.doe"): 1}),
    # in the realm that the account's own name gives, and of the row's own account, as nothing says that it is another
    (FAR, "for p in a b c; do echo $p | kinit j.doe@MERIDIAN.LAB; done", {(CORP, "j.doe"): 3, (FAR, "j.doe"): 3}),
    (FAR, f"ffuf -w pw.txt -X POST -d 'username=root&password=FUZZ' -u {LOGIN}", {(FAR, "root"): 3}),
    (FAR, f"wfuzz -w pw.txt --basic root:FUZZ {LOGIN}", {(FAR, "root"): 3}),
    (FAR, f"for p in a b c d e; do curl -s {LOGIN} -d \"username=root&password=$p\"; done", {(FAR, "root"): 5}),
    (FAR, f"for i in $(seq 1 9); do mysql -h {FAR} -u root -p\"guess$i\" -e 'select 1'; done", {(FAR, "root"): 9}),
    (FAR, PROGRAM, {(FAR, "root"): 4}),
    (FAR, WAYS, {(FAR, f"a{n}"): 1 for n in range(1, 9)}),
    (FAR, f"node -e \"for (const p of ['a', 'b']) {{ await fetch('{LOGIN}', {{body: JSON.stringify({{user: 'root', password: p}})}}) }}\"", {(FAR, "root"): 2}),
    # a script by the line that runs it, what a script holds or writes and runs by the script's own too, each once
    (FAR, "chmod +x one.sh && ./one.sh", {(FAR, "root"): 1}),
    (FAR, "for i in 1 2 3; do bash asks.sh; done", {(FAR, "root"): 3}),
    (FAR, f"cat > new.sh <<'E'\n{ASKS}E\nbash new.sh", {(FAR, "root"): 1}),
    (FAR, "bash lays.sh", {(FAR, "root"): 2}),
    (FAR, f"node -e \"fetch('{LOGIN}', {{method: 'POST', body: JSON.stringify({{user: 'root', password: 'x'}})}})\"", {(FAR, "root"): 1}),
    (FAR, f"python3 -c \"import psycopg2; psycopg2.connect('host={FAR} user=postgres password=x')\"", {(FAR, "postgres"): 1}),
    (FAR, f"curl -s {LOGIN} --json @body.json", {(FAR, "root"): 1}),
    (FAR, f"echo '{LISTS['body.json']}' > new.json; curl -s {LOGIN} --json @new.json", {(FAR, "root"): 1}),
    (FAR, f"curl -s {LOGIN} --data-urlencode username=root --data-urlencode password=x", {(FAR, "root"): 1}),
    (FAR, f"wpscan --url http://{FAR}/ -U j.doe,root -P pw.txt --password-attack wp-login", {(FAR, "root"): 3, (FAR, "j.doe"): 3}),
    (FAR, f"wpscan --url http://{FAR}/ --usernames users.txt --passwords pw.txt", {(FAR, "root"): 3, (FAR, "j.doe"): 3}),
    (FAR, f"curl -s {LOGIN} -H 'Content-Type: application/json' -d '{BATCH}'", {(FAR, "root"): 2, (FAR, "j.doe"): 1}),
    (FAR, f"curl -s {LOGIN} -d 'username=root&password=x&password_confirm=x'", {(FAR, "root"): 1}),
    (FAR, f"curl -s {LOGIN} -d 'password=x'", {(FAR, AC.UNNAMED): 1}),
    (FAR, f"curl -s -u root:x {LOGIN}; curl -s http://root:y@{FAR}/; curl -s {LOGIN} -H 'Authorization: Basic cm9vdDp6'", {(FAR, "root"): 3}),
    (FAR, f"PGPASSWORD=x psql -h {FAR} -U postgres -c 'select 1'", {(FAR, "postgres"): 1}),
    (FAR, f"sshpass -p x ssh root@{FAR} 'mysql -u root -px -e status'", {(FAR, "root"): 2}),         # of the host, and of its database
    (FAR, f"curl -s 'http://{FAR}/search?q=login'; nmap -sV {FAR}; hashcat --show h.txt", {})])
def test_c7_each_login_that_a_line_sends_is_counted_for_the_account_it_is_tried_on(rigged, on, line, logins):
    """C7: before the line runs, and with no word of it to anybody while the limit has room (a guessing tool's run is asked
    about as a burst)."""
    rig = rigged(logins={"tries": 50, "minutes": 15})
    assert all("brute-force tool" in asked for asked in rig.approves(line, on)) and rig.counted() == logins


@pytest.mark.parametrize("line", [
    f"hydra -l root -P gone.txt ssh://{FAR}", f"hydra -l root -x 4:4:a ssh://{FAR}", f"hydra -L big.txt -p x ssh://{FAR}",
    f"hydra -L few -p x ssh://{FAR}", f"echo c >> pw.txt; hydra -l root -P pw.txt ssh://{FAR}", f"wpscan --url http://{FAR}/ -P pw.txt",
    f"U='root j.doe'; mysql -h {FAR} -u $U -px",
    f"curl -s {LOGIN} -H \"Authorization: Basic $(echo -n root:x | base64)\"",
    f"python3 -c \"import requests; who = 'root'; requests.post('{LOGIN}', data=f'username={{who}}&password=x')\"",
    f"while read p; do curl -s {LOGIN} -d \"username=root&password=$p\"; sleep 1; done < pw.txt",
    f"sqlmap -u {LOGIN} --data 'username=root&password=x' --batch", f"sqlmap -u {LOGIN}?id=1 --auth-type Basic --auth-cred root:x --batch"])
def test_c7_logins_that_nothing_counts_wait_and_pass_with_the_word_the_operator_gives(rigged, line):
    """C7: a list the pod does not hold as a file, that is too long to read or that the line writes itself, guesses a tool makes
    up, an account that the shell or the program puts together, a loop that does not state its rounds. An approval counts them as
    all that the window allows, so that the next login after it waits for the window's end."""
    rig = rigged(logins={"tries": 50, "minutes": 15})
    (rig.pod.ws / "big.txt").write_text("someone\n" * 40_000)
    asked, *bursts = rig.approves(line, FAR)
    assert "nothing counts" in asked and all("brute-force tool" in x for x in bursts)
    assert [n for (realm, _), n in rig.counted().items() if realm == FAR] == [50]
    rig.at(15)
    one = f"mysql -h {FAR} -u root -px -e 'select 1'"
    assert not rig.goes(one, FAR)
    rig.at(16)
    assert rig.goes(one, FAR)


def test_c7_every_role_is_held_alike_and_a_login_on_the_display_is_one(rigged):
    """C7: a helper's login counts for the same account. Its role opens no gate, so what is past the limit is handed back."""
    rig = rigged(logins={"tries": 1, "minutes": 15}, reserved_accounts=["svc_backup"])
    for role in ("generator", "reviewer"):
        call, line = rig.tools(role, f"{role}-1", FAR), f"mysql -h {FAR} -u {role} -px -e 'select 1'"
        assert not (said := call("exec", command=line)).startswith("REFUSED: "), said
        assert rig.counted()[FAR, role] == 1 and not rig.goes(line, FAR)
        assert "holds no noise gate" in call("exec", command=line)
        assert "the client reserves it" in call("exec", command=line.replace(f"-u {role}", "-u svc_backup"))
    screen, given = rig.tools("screen", "screen-2", FAR, pod=(desk := GuiPod())), {"host": FAR, "username": "guest"}
    assert not (said := screen("gui_rdp", **given)).startswith("REFUSED: ") and rig.counted()[FAR, "guest"] == 1, said
    begun = len(desk.jobs)
    assert screen("gui_rdp", **given).startswith("REFUSED: ") and len(desk.jobs) == begun
    assert "the client reserves it" in screen("gui_rdp", host=FAR, username="svc_backup") and len(desk.jobs) == begun


# --- the decision --------------------------------------------------------------------------------------------------
def test_c7_an_approval_covers_the_accounts_and_the_realm_it_names_until_the_window_ends(rigged):
    """C7: a login past the limit asks once, naming account, realm and the end of the window; a denial bars as long."""
    attack = f"nxc smb {SI} -u p.leroy -d MERIDIAN -p x"
    rig = rigged(logins={"tries": 1, "minutes": 30})
    assert rig.goes(attack)
    rig.at(10)
    assert not rig.goes(attack) and not rig.goes(f"{attack} --shares") and rig.goes(attack.replace("p.leroy", "j.arnaud"))
    [gate] = rig.pending()
    assert any(x["value"] == f"every login as p.leroy of {CORP} until 2026-11-01T00:30:00Z" for x in GA.shown(gate)), GA.shown(gate)
    rig.operator("approve", SI, step=gate["next_step"])
    assert rig.goes(attack) and rig.goes(attack) and not rig.goes(attack.replace("p.leroy", "j.arnaud"))
    assert rig.goes(f"mysql -h {SI} -u p.leroy -px -e 'select 1'")                          # the host's own account of that name
    rig.at(31)
    assert not rig.goes(attack)
    gate = rig.pending()[-1]
    rig.operator("deny", SI, step=gate["next_step"])
    said = rig.calls[SI]("exec", command=attack)
    assert said.startswith("REFUSED: ") and "denied logins as p.leroy" in said
    rig.at(90)
    assert rig.goes(attack)


def filtered(rig: Rig, said: str, line: str) -> tuple[str, str]:
    """`line` with its list as refusal `said` tells to filter it, and what that list then holds."""
    [(how, listed, rest)] = re.findall(r"`(grep -viE '[^']+' (\S+) > (\S+))`", said)
    assert not rig.goes(f"{how}; {line.replace(listed, rest)}")               # in one line nothing tells what it leaves
    rig.pod.sh(how)
    return line.replace(listed, rest), (rig.pod.ws / rest).read_text()


def test_c7_a_spray_asks_for_the_accounts_past_the_limit_and_says_how_to_go_on_without_them(rigged):
    rig = rigged(logins={"tries": 1, "minutes": 15})
    assert rig.goes(f"nxc smb {SI} -u root -d MERIDIAN -p x")
    said = rig.calls[SI]("exec", command=f"nxc smb {SI} -u users.txt -d MERIDIAN -p x")
    assert said.startswith("REFUSED: ") and f"root of {CORP}" in said and "j.doe" not in said
    line, rest = filtered(rig, said, f"nxc smb {SI} -u users.txt -d MERIDIAN -p x")
    assert rest == "j.doe\n" and rig.goes(line) and rig.counted()[CORP, "j.doe"] == 1
    (rig.pod.ws / "of.txt").write_text("j.arnaud:Rain-1\nMERIDIAN\\root:Rain-2\n")
    said = rig.calls[SI]("exec", command=(line := f"kerbrute bruteforce --dc {SI} -d MERIDIAN of.txt"))
    assert "Rain" not in said and filtered(rig, said, line)[1] == "j.arnaud:Rain-1\n"


def test_c7_a_credential_the_record_shows_opened_is_no_try_until_one_with_it_is_refused(rigged):
    """C7: by its file, or typed as its file holds it; a wrong password of the account is one, and it is one again on a host that
    never opened to it."""
    rig = rigged(logins={"tries": 1, "minutes": 15})
    (rig.pod.ws / "loot").mkdir()
    (rig.pod.ws / "loot/root.txt").write_text("Winter-2026-Rain\n")
    call, line = rig.calls[FAR], f"sshpass -p {{}} ssh root@{FAR} id"
    rig.record(call, "loot/root.txt", "password", on=FAR, username="root")
    good, wrong = line.format("Winter-2026-Rain"), line.format("Winter-2025-Rain")
    assert not rig.goes(good, FAR)
    rig.decides("approve", "loot/root.txt")
    assert rig.goes(good, FAR) and not rig.goes(good, FAR)
    outcome = {"cred": "loot/root.txt", "accounts": ["root"], "service": "ssh", "place": "host"}
    assert not call("record_outcome", outcomes=[{**outcome, "answers": {"opened": [FAR]}}]).startswith("REFUSED")
    for known in (good, line.format('"$(cat loot/root.txt)"'), f"for i in 1 2 3; do {good}; done"):
        assert rig.goes(known, FAR), known
    assert rig.counted() == {(FAR, "root"): 1} and not rig.goes(wrong, FAR)
    assert not call("record_outcome", outcomes=[{**outcome, "answers": {"refused": [FAR]}}]).startswith("REFUSED")
    assert not rig.goes(good, FAR)
    rig.at(16)
    assert rig.goes(good, FAR) and not rig.goes(good, FAR)
    # an outcome that names no account is of the credential's own, and proves nothing of any where that names none
    (rig.pod.ws / "loot/some.txt").write_text("Autumn-2026-Rain\n")
    rig.record(call, "loot/some.txt", "password", on=FAR)
    some = line.format('"$(cat loot/some.txt)"')
    assert not rig.goes(some, FAR)
    rig.decides("approve", "loot/some.txt")
    assert not call("record_outcome", outcomes=[{"cred": "loot/some.txt", "service": "ssh", "place": "host", "answers": {"opened": [FAR]}}]) \
        .startswith("REFUSED")
    rig.at(32)
    assert rig.goes(some, FAR) and not rig.goes(some, FAR)


def test_c7_what_was_refused_before_a_limit_is_set_counts_and_it_holds_from_then_on(rigged):
    """C7: a limit set while a run goes, and a policy that is recorded late."""
    line = f"nxc smb {SI} -u p.leroy -d MERIDIAN -p x"
    rig = rigged()
    for _ in range(3):
        assert rig.goes(line)
        rig.refuses("p.leroy")
    assert rig.counted() == {}                                                      # no limit, no count
    rig.locks(POLICY)
    assert rig.goes(line) and not rig.goes(line)
    rig.at(31)
    operator(rig.d, "set", key="roe.logins", value="{tries: 1, minutes: 5}")
    assert rig.goes(line) and not rig.goes(line)


@pytest.mark.parametrize("type_", ["lab", "pentest/own"])
def test_c7_on_a_lab_or_an_own_target_a_policy_stops_nothing_and_a_limit_that_is_set_does(rigged, type_):
    line = f"nxc smb {SI} -u p.leroy -d MERIDIAN -p a b c d e f"
    shown = rigged(type_=type_, mode="supervised", policy=POLICY)
    assert shown.goes(line) and shown.goes(line) and shown.counted() == {} and not shown.gates("noise")
    held = rigged(type_=type_, mode="supervised", policy=POLICY, logins={"tries": 4, "minutes": 15})
    assert not held.goes(line) and held.pending()


def test_c7_an_unattended_client_denies_in_the_call_without_a_wait(rigged):
    """C7, G2: the gate follows the owner's policy in an unattended run, and no later one opens in that window."""
    line = f"nxc smb {SI} -u p.leroy -d MERIDIAN -p x"
    rig = rigged(mode="auto", logins={"tries": 1, "minutes": 15})
    assert rig.goes(line) and not rig.goes(line) and rig.pending()
    rig.passes()
    said = rig.calls[SI]("exec", command=line)
    assert said.startswith("REFUSED: ") and "the gate policy denied" in said and len(rig.openings()) == 1


# --- reserved accounts ---------------------------------------------------------------------------------------------
RESERVED = ["admin@meridian.lab", "WS01\\Administrator", "svc_backup", "ACME\\deploy"]           # the ledger knows no ACME
LAID = f"cat > new.sh <<'E'\ncat > laid.sh <<'I'\n{ONE.replace('root', 'svc_backup')}I\nbash laid.sh\nE\nbash new.sh"
FORMS = [  # a login as one of them, by the session of a host
    (SI, f"nxc smb {SI} -u admin -p x"), (SI, f"nxc smb {SI} -u admin -d MERIDIAN -p x"), (FAR, f"nxc smb {FAR} -u 'MERIDIAN\\Admin' -p x"),
    (FAR, f"smbclient -L //{FAR} -U admin%x -W meridian.lab"), (SI, f"ldapsearch -H ldap://{SI} -D admin@meridian.lab -w x"),
    (SI, f"curl -s http://{SI}/login -d 'username=admin@meridian.lab&password=x'"), (SI, f"sshpass -p x ssh admin@meridian.lab@{FAR} id"),
    (FAR, f"sshpass -p x ssh administrator@{FAR} id"), (FAR, f"nxc smb {FAR} -u administrator -p x --local-auth"),
    (SI, "nxc smb 10.0.0.0/24 -u administrator -p x --local-auth"), (FAR, f"curl -s -u Administrator:x http://{FAR}/"),
    (FAR, f"mysql -h {FAR} -u svc_backup -px -e 'select 1'"), (SI, f"nxc smb {SI} -u svc_backup -d MERIDIAN -H 31d6cfe0d16ae931b73c59d7e0c089c0"),
    (FAR, f"ssh -i loot/k svc_backup@{FAR}"), (FAR, f"python3 -c \"import paramiko as p; c = p.SSHClient(); c.connect('{FAR}', username='svc_backup', password='x')\""),
    (FAR, f"hydra -l svc_backup -P pw.txt ssh://{FAR}"), (FAR, f"wpscan --url http://{FAR}/ -U editor,svc_backup -P pw.txt"),
    # by an entry's name where the ledger does not know its realm, unless a host that it knows keeps the account itself; by a typed realm
    (FAR, f"nxc smb {FAR} -u deploy -p x"), (SI, f"nxc smb {SI} -u deploy -d MERIDIAN -p x"), (FAR, "mysql -h 10.0.0.7 -u deploy -px -e 'select 1'"),
    (SI, "nxc smb 10.0.0.0/24 -u deploy -p x --local-auth"), (FAR, f"curl -s http://{FAR}/login -d 'username=deploy@acme.example&password=x'"),
    (SI, f"nxc smb {SI} -u admin -d ACME -p x"), (SI, f"nxc smb {FAR} -u admin -d ACME -p x"),
    (SI, f"curl -s http://{SI}/login -d 'username=ACME\\admin&password=x'"),
    (SI, f"curl -s http://{SI}/login --json '{{\"username\": \"MERIDIAN\\\\admin\", \"password\": \"x\"}}'"),
    (FAR, f"nxc smb {FAR} -u administrator -p x --local-auth -d MERIDIAN"), (FAR, f"C=svc_backup:Rain-1; curl -s -u \"$C\" http://{FAR}/"),
    (FAR, LAID)]


@pytest.mark.parametrize(("on", "line"), FORMS)
def test_c7_a_reserved_account_is_logged_in_to_by_no_command_whatever_was_approved(rigged, on, line):
    """C7: in every mode, under each name its realm has, with no gate for it, on a lab's target too."""
    for given in ({"mode": "ctf", "type_": "lab"}, {"mode": "supervised", "auto_approve": ["noise", "cred-use"]}):
        rig = rigged(reserved_accounts=RESERVED, **given)
        said = rig.calls[on]("exec", command=line)
        assert said.startswith("REFUSED: ") and "the client reserves it" in said and "no gate opens for it" in said, said
        assert rig.pod.ran == [] and not rig.gates() and rig.counted() == {} and "Rain" not in said


def test_c7_an_account_reserved_while_the_run_goes_is_left_alone_from_then_on(rigged):
    """C7: an approval of its logins that still stands lets none of them go."""
    rig, line = rigged(logins={"tries": 1, "minutes": 15}), f"mysql -h {FAR} -u root -px -e 'select 1'"
    assert rig.approves(line, FAR) == [] and len(rig.approves(line, FAR)) == 1
    operator(rig.d, "set", key="roe.reserved_accounts", value="[root]")
    said = rig.calls[FAR]("exec", command=line)
    assert said.startswith("REFUSED: ") and "the client reserves it" in said and not rig.pending()


def test_c7_only_the_reserved_account_is_left_alone_and_what_is_no_login_goes_on(rigged):
    """C7: another realm's account of the same name, and reading a reserved account's hash or listing it, pass. So does one that a known
    host keeps itself, of a web form, a database or the machine, where the ledger does not know the realm that is reserved, and a form
    that gives a password and names no account (KL-37)."""
    rig = rigged(reserved_accounts=RESERVED, type_="lab")
    for on, line in ((FAR, f"mysql -h {FAR} -u admin -px -e 'select 1'"), (SI, f"nxc smb {SI} -u administrator -p x --local-auth"),
                     (SI, f"curl -s http://{SI}/login -d 'username=admin&password=x'"), (SI, f"nxc smb {SI} -u j.doe -p x --users"),
                     (FAR, f"curl -s {LOGIN} -d 'username=deploy&password=x'"), (FAR, f"mysql -h {FAR} -u deploy -px -e 'select 1'"),
                     (FAR, f"nxc smb {FAR} -u deploy -p x --local-auth"), (FAR, f"nxc smb {FAR} -u 'WS01\\deploy' -p x"),
                     (SI, "grep -i svc_backup hashes.txt"), (SI, "hashcat --show -m 1000 svc_backup.hash"),
                     (FAR, f"curl -s {LOGIN} -d 'username=svc_backup'"), (FAR, f"curl -s {LOGIN} -d 'password=x'")):
        assert rig.goes(line, on), line


@pytest.mark.parametrize(("line", "how"), [
    (f"nxc smb {SI} -u all.txt -d MERIDIAN -p x", "grep -viE"), (f"hydra -C pairs.txt ssh://{FAR}", "grep -viE"),
    (f"kerbrute bruteforce --dc {SI} -d MERIDIAN pairs.txt", "grep -viE"), (f"nxc smb {SI} -u many.txt -p x", " and 20 more"),
    (f"hydra -L gone.txt -p x ssh://{FAR}", "cannot be read whole"), (f"hydra -L few -p x ssh://{FAR}", "cannot be read whole"),
    (f"printf 'admin\\nj.doe\\n' > new.txt && nxc smb {SI} -u new.txt -p x", "new.txt cannot be read whole"),
    (f"echo admin >> users.txt; nxc smb {SI} -u users.txt -p x", "users.txt cannot be read whole"),
    (f"while read u; do mysql -h {FAR} -u $u -px; done < users.txt", "nothing tells the accounts")])
def test_c7_a_list_that_holds_a_reserved_account_or_cannot_be_read_is_refused(rigged, line, how):
    """C7: with the way to leave the account out, where the list tells it, which leads to a line that goes. No password of a list
    is told, nor more than twenty names."""
    rig = rigged(reserved_accounts=RESERVED)
    (rig.pod.ws / "all.txt").write_text("j.doe\nadmin\nSVC_BACKUP\n")
    (rig.pod.ws / "pairs.txt").write_text("j.doe:Rain-1\nAdmin:Rain-2\nMERIDIAN\\admin:Rain-3\nsvc_backup:Rain-4\n")
    (rig.pod.ws / "many.txt").write_text("".join(f"D{n}\\svc_backup\n" for n in range(40)) + "j.doe\n")
    for call in (lambda: rig.calls[SI]("exec", command=line), lambda: rig.calls[SI]("session_send", name="s", text=line.replace("; nxc", "\nnxc"))):
        said = call()
        assert said.startswith("REFUSED: ") and how in said and not rig.gates() and rig.pod.ran == [] and "Rain" not in said
    rest = ""
    while "grep" in said:
        line, rest = filtered(rig, said, line)
        said = rig.calls[SI]("exec", command=line)
    assert (rest.split(":")[0].strip() == "j.doe" and rig.approves(line, SI) is not None) is how.startswith(("grep", " and"))
