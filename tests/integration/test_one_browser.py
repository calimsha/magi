"""The engagement's one browser on the pod image's own tools: those that read a file of the pod's home and
those a line gives `$UA`, against a server that writes down the name each request carried and the header that identifies the tester."""
import pytest

from magi.engagement import browsers
from magi.engagement.models import ScanPolicy
from magi.exec.service import ExecService

PORT = 8099
SERVER = f"""import http.server
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        with open("/workspace/asked.log", "a") as f:
            print(self.path, self.headers.get("user-agent"), self.headers.get("x-bug-bounty"), sep="\\t", file=f)
        self.send_response(200)
        self.send_header("content-type", "text/html")
        self.end_headers()
        self.wfile.write(b"<title>a</title>")
    do_HEAD = do_POST = do_OPTIONS = do_PROPFIND = do_GET
    def log_message(self, *a):
        pass
http.server.ThreadingHTTPServer(("0.0.0.0", {PORT}), H).serve_forever()
"""
TEMPLATE = """id: one
info: {name: one, author: x, severity: info}
http:
  - raw: ["GET /own HTTP/1.1\\nHost: {{Hostname}}\\nUser-Agent: Nacos-Server\\n\\n", "GET /plain HTTP/1.1\\nHost: {{Hostname}}\\n\\n"]
    matchers: [{type: status, status: [200]}]
"""
URL = f"http://127.0.0.1:{PORT}"
NUCLEI = f"nuclei -u {URL} -t /workspace/one.yaml -duc -ni -silent < /dev/null"
LINES = {
    "httpx": f"echo {URL} | httpx -silent",
    "httpx -H": f'echo {URL} | httpx -silent -H "X-Other: 1" -H "User-Agent: $UA"',
    "katana": f"katana -u {URL} -d 1 -silent",
    "katana -H": f'katana -u {URL} -d 1 -silent -H "User-Agent: $UA" -H "X-Other: 1"',
    "nuclei": NUCLEI,
    "ffuf": f"ffuf -u {URL}/FUZZ -w /workspace/words.txt -s < /dev/null",
    "feroxbuster": f"feroxbuster -u {URL} -w /workspace/words.txt -n -q",
    "curl": f"curl -s {URL}/",
    "curl -q": f'curl -q -s -A "$UA" {URL}/',
    "wget": f"wget -q -O /dev/null {URL}/",
    "sqlmap": f'sqlmap -u "{URL}/?id=1" --batch --smart --user-agent "$UA"',
    "nmap": f"nmap -sT -Pn -n -p {PORT} --script +http-title --script-args \"http.useragent='$UA'\" 127.0.0.1",
}


@pytest.fixture(scope="module")
def ask(docker_client, exegol_image):
    """`ask(line)`: the (path, name, header) of each request the worker's command `line` made."""
    box = docker_client.containers.run(exegol_image, entrypoint=["sleep", "infinity"], detach=True, name="magi-test-browser",
                                       labels={"source": "magi-test"}, auto_remove=True, init=True)
    try:
        svc = ExecService(box.name, client=docker_client, scan=lambda: ScanPolicy(user_agent=browsers.pick("acme"), headers=["X-Bug-Bounty: me"]))
        for path, text in (("server.py", SERVER), ("one.yaml", TEMPLATE), ("words.txt", "x1\nx2\n")):
            svc.write_file(f"/workspace/{path}", text)
        box.exec_run(["python3", "/workspace/server.py"], detach=True)
        code, _out, err = svc.sh(f"for i in $(seq 50); do curl -s -o /dev/null {URL}/ && exit 0; sleep 0.2; done; exit 1")
        assert code == 0, err

        def ask(line: str) -> set[tuple[str, ...]]:
            svc.sh("rm -f /workspace/asked.log")
            ended = svc.job_wait(svc.job_start(line), 300)
            assert ended.status == "done", ended.text()
            _code, out, _err = svc.sh("cat /workspace/asked.log")
            asked = {tuple(x.split("\t")) for x in out.splitlines()}
            assert asked, ended.text()
            return asked
        yield ask
    finally:
        box.remove(force=True)


@pytest.mark.parametrize("line", LINES.values(), ids=LINES)
def test_a_tool_of_the_image_asks_under_the_engagements_browser(ask, line):
    asked = ask(line)
    assert {name for _path, name, _header in asked} == {browsers.pick("acme")}
    if "$UA" not in line:              # a line that gives the name itself gives the header itself too
        assert {header for *_, header in asked} == {"me"}


def test_a_template_keeps_its_own_name_where_the_line_drops_the_files(ask):
    assert ("/own", "Nacos-Server") in {x[:2] for x in ask(f"{NUCLEI} -H Accept-Language:en")}
