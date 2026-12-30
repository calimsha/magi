"""What the web archives hold of a run's names: `python3 -I asks_archives.py ZONES KEPT THREADS AGENT` asks the Wayback Machine,
Common Crawl and urlscan, each at a pace of its own and at most THREADS searches at once; curl asks under AGENT, the browser's name. ZONES
holds a name and the domain it was registered under a line, "" for a cloud's own. The addresses told stand under the directory
KEPT, in a `.urls` file a search. It prints a line a name: which archives gave a full answer for it or a part of one, and which
gave none or only a part, and why. Where no archive answered the run fails."""
import json
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path


def main(names, to, threads, agent):
    zones, kept = [x.split("\t") for x in Path(names).read_text().splitlines()], Path(to)
    # searches at once, fewer where the scan policy is lower, and seconds before each: Wayback refuses over 60 requests a
    # minute and shuts out who goes on, urlscan over 30 searches a minute or 100 an hour of an address with no key
    archives = {"wayback": (2, 3), "commoncrawl": (1, 1), "urlscan": (1, 2)}
    # a domain that holds several of the names is one search, any other name one of its own, and so is each name of a cloud,
    # which stands with no domain: the domain that holds most names first, the names of the clouds last
    under = {}
    for name, domain in zones:
        under.setdefault(domain, []).append(name)
    searches = []
    for domain, held in sorted(under.items(), key=lambda x: (not x[0], -len(x[1]))):
        searches += [("*." + domain, held)] if domain and len(held) > 1 else [(name, [name]) for name in held]

    end, most, bound = time.monotonic() + 600, max(120, 600 // len(searches)), 100000
    # the times in a row each archive gave nothing: one that is down is asked eight times, not for every search
    failed = dict.fromkeys(archives, 0)
    # what is said of an archive that refused for its rate, which is asked nothing more
    shut = {}
    kept.mkdir()

    def get(archive, url, at, left):
        head, body = at.with_suffix(".head"), at.with_suffix(".body")
        head.touch()
        body.touch()
        curl = ["curl", "-q", "-A", agent, "-sS", "-m", str(int(left)), "-D", str(head), "-o", str(body), url]
        code = subprocess.run(curl, stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False).returncode
        lines = head.read_text(errors="replace").lower().splitlines()
        status = [x.split()[1] for x in lines if x.startswith("http/")][-1:]
        wait = [x.partition(":")[2].strip() for x in lines if x.startswith("retry-after:")][-1:]
        if status == ["429"]:
            reopens = time.gmtime(time.time() + int(wait[0])) if wait and wait[0].isdigit() else None
            until = time.strftime(" until %Y-%m-%d %H:%M UTC", reopens) if reopens else ""
            shut[archive] = "%s (refused for its rate%s)" % (archive, until)
        return code, body.read_text(errors="replace") if status == ["200"] else None

    # each gives the addresses it was told, whether the archive has no more and whether a bound of the search cut it
    def wayback(name, at, left):
        of = "&matchType=domain" if name.startswith("*.") else "&matchType=host"
        url = "https://web.archive.org/cdx/search/cdx?fl=original&collapse=urlkey&limit=%d&url=" % bound
        code, body = get("wayback", url + name.removeprefix("*.") + of, at, left)
        urls = (body or "").split("\n")[:-1]
        return urls, code == 0 and body is not None and len(urls) < bound, len(urls) >= bound or code == 28 and bool(urls)

    def urlscan(name, at, left):
        # with no key a search gives 100 scans of the last 30 days, and `has_more` is false whatever `total` says
        url = "https://urlscan.io/api/v1/search/?size=100&q=page.domain:"
        _, body = get("urlscan", url + name.removeprefix("*."), at, left)
        try:
            told = json.loads(body or "")
        except ValueError:
            return [], False, False
        urls = [(x.get("page") or {}).get("url") or "" for x in told.get("results", [])]
        cut = told.get("total", 0) > len(urls)
        return urls, not cut, cut

    def commoncrawl(name, at, left):
        subs = ["--subs"] if name.startswith("*.") else []
        gau = ["gau", *subs, "--verbose", "--retries", "1", "--providers", "commoncrawl", name.removeprefix("*.")]
        out, log = at.with_suffix(".out"), at.with_suffix(".log")
        with out.open("wb") as told, log.open("wb") as err:
            try:
                code = subprocess.run(gau, stdin=subprocess.DEVNULL, stdout=told, stderr=err, timeout=left, check=False).returncode
            except subprocess.TimeoutExpired:
                code = None
        warned = [x for x in log.read_text(errors="replace").splitlines() if "level=warning" in x and "error reading config" not in x]
        urls = out.read_text(errors="replace").split("\n")[:-1]
        if warned and (still := end - time.monotonic()) >= 1:
            get("commoncrawl", "https://index.commoncrawl.org/collinfo.json", at, min(still, 20))
        return urls, code == 0 and not warned, code is None and bool(urls)

    def ask(archive, n, first=None):
        """Whether the archive told anything of search n, and what is said of it where it did not tell all: its name alone is
        asked again. `first`: what the first round had, which a second adds to."""
        pause = archives[archive][1] if n or first else 0
        # none starts that has not a second left after its pause, the shortest bound of a request
        if archive in shut or failed[archive] >= 8 or end - time.monotonic() < pause + 1:
            return first or (False, shut.get(archive, archive))
        time.sleep(pause)
        at = kept / ("%s-%d%s" % (archive, n, "-again" if first else ""))
        left = max(1, min(most, end - time.monotonic()))
        urls, whole, cut = {"wayback": wayback, "commoncrawl": commoncrawl, "urlscan": urlscan}[archive](searches[n][0], at, left)
        at.with_suffix(".urls").write_text("".join(x + "\n" for x in urls))
        failed[archive] = 0 if whole or urls else failed[archive] + 1
        said = "" if whole else "%s (in part)" % archive if cut else shut.get(archive, archive)
        return whole or bool(urls) or bool(first and first[0]), said

    def rounds(archive):
        with ThreadPoolExecutor(min(archives[archive][0], int(threads))) as pool:
            got = list(pool.map(lambda n: ask(archive, n), range(len(searches))))
            # an archive fails in passing too: once asked for everything, it is asked again for what it failed for
            return list(pool.map(lambda n: ask(archive, n, got[n]) if got[n][1] == archive else got[n], range(len(searches))))

    with ThreadPoolExecutor(len(archives)) as pool:
        asked = dict(zip(archives, pool.map(rounds, archives)))
    rows = {}
    for n, (_, held) in enumerate(searches):
        answered = ",".join(archive for archive in archives if asked[archive][n][0])
        rows.update(dict.fromkeys(held, (answered, ",".join(filter(None, (asked[archive][n][1] for archive in archives))))))
    print("host\tanswered\tunanswered")
    for name, _ in zones:
        print(name.removeprefix("*."), *rows[name], sep="\t")
    sys.exit(None if any(answered for answered, _ in rows.values()) else "no archive answered")


if __name__ == "__main__":
    main(*sys.argv[1:])
