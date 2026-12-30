"""What a resolver says of a name whose server fails or refuses, of which dnsx prints no line: `ask`, by which `ext-mail` asks
for its records too. `python3 -I asks_dns.py RESOLVERS RATE ZONES EXCLUDED FOUND TABLE` asks for one name of each domain of a run
of which dnsx brought none, `MOST` domains at most, those that hold most names first, and where that name does not exist for the
domain itself, but for one that EXCLUDED holds. ZONES holds a name and the domain it was registered under a line, "" for a
cloud's own, FOUND the lines of dnsx. A name's domain is the one right above it, up to the registered one: `corp.x.test` may
have servers of its own, which refuse where those of `x.test` answer. TABLE says of each name whether it was `answered` for and
what was `unanswered`, and why. Where nobody answered for any domain the run fails."""
import json
import re
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

MOST = 50


def ask(name, record, resolvers, pause):
    """(status, the resolver that said it, the records) of the first of `resolvers` that knows whether `name` has a `record`; where
    none does, the last status told, "" and None. It waits `pause` seconds before each question."""
    status = "no reply"
    for at in resolvers.split(","):
        time.sleep(pause)
        dig = ["dig", "-r", "+noall", "+comments", "+answer", "+time=3", "+tries=2", "@" + at, "-t", record, "-q", name]
        told = subprocess.run(dig, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, text=True, errors="replace", check=False).stdout
        said = re.search(r"^;; ->>HEADER<<-.* status: (\w+)", told, re.MULTILINE)
        status = said[1] if said else status
        if status in ("NOERROR", "NXDOMAIN"):
            return status, at, re.findall(r"^\S+\s+\d+\s+IN\s+" + record + r"\s+(.+)$", told, re.MULTILINE)
    return status, "", None


def main(resolvers, rate, *files):
    zones, excluded, found = [Path(x).read_text().splitlines() for x in files[:3]]
    held, got = {}, {json.loads(x)["host"] for x in found}
    for name, domain in (x.split("\t") for x in zones):
        above = name.partition(".")[2]
        held.setdefault(above if domain and above.endswith(domain) else domain, []).append(name)
    left = sorted((x for x in held if got.isdisjoint(held[x])), key=lambda x: -len(held[x]))
    itself = {x for x in left if x and not any(re.fullmatch(y, x) for y in excluded)}
    # at once, so that fifty domains nobody replies for take minutes, and together at RATE
    many = min(8, len(left)) or 1

    def look(domain):
        """(status, the resolver that said it, whether the whole domain is missing), by its first name."""
        name, pause = held[domain][0], many / int(rate)
        status, at, _ = ask(name, "A", resolvers, pause)
        missing = status == "NXDOMAIN" and domain in itself and (domain == name or ask(domain, "A", resolvers, pause)[0] == status)
        return status, at, missing

    with ThreadPoolExecutor(many) as pool:
        told = dict(zip(left, pool.map(look, left[:MOST])))
    said = {x: ("resolvers", "") for x in held}
    for x in left:
        status, at, missing = told.get(x, ("past the first %d domains" % MOST, "", False))
        if not at:
            said[x] = "", "resolvers (%s)" % status
        elif missing:
            said[x] = "resolvers", "%s (%s knows no such domain)" % (x, at)
    with open(files[3], "w") as f:
        f.writelines("\t".join(x) + "\n" for x in [("host", "answered", "unanswered"), *((n, *said[x]) for x in held for n in held[x])])
    if held and not any(answered for answered, _ in said.values()):
        sys.exit("no answer from %s: %s" % (resolvers, ", ".join(sorted({status for status, _, _ in told.values()}))))


if __name__ == "__main__":
    main(*sys.argv[1:])
