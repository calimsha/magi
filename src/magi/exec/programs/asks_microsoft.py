"""What Microsoft's sign-in service says of a run's domains: `python3 -I asks_microsoft.py DOMAINS SERVICE BODY AGENT` prints a JSON
line a domain of DOMAINS: its OpenID document (`openid`) and its realm (`realm`), null for one not answered, whether it was
`asked`, and `why` not. Two requests a domain, `MOST` domains at most, a second before each, under the browser's name AGENT, and
none more once the service refused for its rate. SERVICE holds the service's host, nothing where the scope excludes it; BODY is
where a reply is written."""
import json
import subprocess
import sys
import time
from pathlib import Path

MOST = 20


def main(listed, host, reply, agent):
    domains, service, body = Path(listed).read_text().split(), Path(host).read_text().strip(), Path(reply)
    shut = "" if service else "the scope excludes it"

    def ask(path):
        """The object a request was answered with, None for none. An error Microsoft words is an answer, one of its servers is
        none."""
        nonlocal shut
        for _ in range(2):
            if shut:
                return None
            time.sleep(1)
            body.write_bytes(b"")
            curl = ["curl", "-q", "-A", agent, "-sS", "-m", "20", "-o", str(body), "-w", "%{http_code} %header{retry-after}",
                    "https://%s/%s" % (service, path)]
            done = subprocess.run(curl, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, text=True, check=False)
            status, _, wait = done.stdout.partition(" ")
            if status == "429":
                until = time.strftime(" until %Y-%m-%d %H:%M UTC", time.gmtime(time.time() + int(wait))) if wait.isdigit() else ""
                shut = "refused for its rate" + until
            try:
                told = json.loads(body.read_text(errors="replace"))
            except ValueError:
                continue
            if isinstance(told, dict) and status < "429":
                return told
        return None

    for n, domain in enumerate(domains):
        asked = n < MOST
        openid = ask("%s/v2.0/.well-known/openid-configuration" % domain) if asked else None
        realm = ask("getuserrealm.srf?login=%s&json=1" % domain) if asked else None
        why = shut if asked else "past the first %d domains" % MOST
        print(json.dumps({"domain": domain, "asked": asked and service != "", "openid": openid, "realm": realm, "why": why}))


if __name__ == "__main__":
    main(*sys.argv[1:])
