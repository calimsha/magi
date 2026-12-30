"""Which families of page a crawl's replies are of: `python3 -I reads_replies.py SHAPES CRAWL`. SHAPES holds a family and a pattern a
line, as JSON, CRAWL a reply a line, as katana writes it. The first `READ` characters of each body are searched; a line of JSON a
reply and family is printed as it is found, its URL and status and no text of the page. A reply that takes over a second is
left unread, and the run ends in error with how many were."""
import json
import re
import signal
import sys

READ = 262144


def late(*_):
    raise TimeoutError


def main(patterns, crawl):
    signal.signal(signal.SIGALRM, late)
    with open(patterns) as f:
        shapes = [(family, re.compile(shape)) for family, shape in map(json.loads, f)]
    unread = 0
    with open(crawl, encoding="utf-8", errors="replace") as f:
        for line in f:
            signal.setitimer(signal.ITIMER_REAL, 1)
            try:
                crawled = json.loads(line)
                reply = crawled.get("response") or {}
                body = (reply.get("body") or "")[:READ]
                held = dict.fromkeys(family for family, shape in shapes if shape.search(body))
                told = [json.dumps({"reply": family, "url": crawled["request"]["endpoint"], "status": reply["status_code"]}) for family in held]
            except Exception:  # noqa: BLE001 - whatever is wrong with a reply, it is counted as unread
                unread += 1
                continue
            finally:
                signal.setitimer(signal.ITIMER_REAL, 0)
            for each in told:
                print(each, flush=True)
    if unread:
        sys.exit("%d replies not read" % unread)


if __name__ == "__main__":
    main(*sys.argv[1:])
