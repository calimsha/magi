"""`ext-exposed` with the pod image's nuclei and templates, on servers of the pod itself (needs Docker + the
image): one where every file of the list lies, and those that answer every path alike."""
import json
from collections import Counter
from pathlib import Path
from urllib.parse import urlsplit

import fixtures.exposed_site as site
import pytest
from fixtures.scope import scope_check

from magi.engagement.models import ScanPolicy
from magi.exec.pipelines import Built, Policy, load_pipelines, pipelines_dir, plan, resolve_seed
from magi.exec.service import ExecService

PORT = 8100
ROWS = {row[0]: row[1].split(",") for line in (pipelines_dir() / "exposed-files.tsv").read_text().splitlines()
        if not line.startswith("#") for row in [line.split("\t")]}


@pytest.fixture(scope="module")
def svc(docker_client, exegol_image):
    box = docker_client.containers.run(exegol_image, entrypoint=["sleep", "infinity"], detach=True, name="magi-test-exposed",
                                       labels={"source": "magi-test"}, auto_remove=True, init=True)
    try:
        yield ExecService(box.name, client=docker_client)
    finally:
        box.remove(force=True)


def test_every_file_of_the_list_is_found_once_and_a_server_that_answers_every_path_alike_gives_none(svc):
    def sh(script: str, *args: str, stdin: str = "") -> str:
        code, out, err = svc.sh(script, args=list(args), stdin=stdin.encode())
        assert code == 0, err
        return out

    def write(path: str, text: str) -> None:
        sh('mkdir -p "$(dirname "$1")" && cat > "$1"', path, stdin=text)
    write("/workspace/site.py", Path(site.__file__).read_text())
    served = svc.job_start(f"exec python3 /workspace/site.py {PORT} > /workspace/site.log")
    last = PORT + len(site.WALLS)
    sh(f"for i in $(seq 50); do curl -s -o /dev/null http://127.0.0.1:{last}/ && exit 0; sleep 0.2; done; exit 1")
    sc = scope_check("host 127.0.0.1")
    ends = tuple(f"http://127.0.0.1:{port}" for port in range(PORT, last + 1))
    run = plan(load_pipelines()["ext-exposed"], resolve_seed(sc, "127.0.0.1"), Built(ends), sc, Policy(ScanPolicy(http_rps=200)))
    for path, text in run.files.items():
        write(path, text)
    ended = svc.job_wait(svc.job_start(run.command), 600)
    assert (ended.status, ended.exit_code) == ("done", 0), ended.stderr
    assert sh('cat "$1"', f"{run.work}/logins.txt") == ""         # each row has its template, which asks for its pages alone
    found = [json.loads(line) for line in sh('cat "$1"', f"{run.out}/nuclei.jsonl").splitlines()]
    at = {(f["template-id"], urlsplit(f["matched-at"]).port, urlsplit(f["matched-at"]).path) for f in found}
    assert at == {(row, PORT, page) for row, pages in ROWS.items() for page in pages if page in site.LEFT}
    assert site.SECRET not in json.dumps(found) and not any({"request", "response", "extracted-results"} & f.keys() for f in found)
    asked = Counter(tuple(line.split(" ")) for line in sh("cat /workspace/site.log").splitlines() if not line.endswith(" /"))
    assert {path for (_, _, path), n in asked.items() if n > 1} == {"/.env", "/.git/config"} and max(asked.values()) == 2     # asked first
    assert {method for _, method, _ in asked} == {"GET"}
    for port in range(PORT + 1, last + 1):
        assert sorted(path for p, _, path in asked if p == str(port)) == sorted(page for pages in ROWS.values() for page in pages)
    svc.job_kill(served)
