"""Which hosts a scan by a list of names goes on to: `python3 -I asks_first.py FRONTS NAMES DOT_NAME LEFT RULED UNSEEN COMMAND...`.

What stands before a host may refuse a request for the name it holds, and counts how often. So each of NAMES (joined by
commas), which begin with a dot, is asked before the list, of one host at a time among those behind the same address or CDN.
Where one is refused, DOT_NAME is asked there, which nobody has a rule for: a server that refuses it too refuses every name
that begins with a dot, and is asked no other such name; else none of NAMES is asked for another of these hosts. FRONTS holds
an endpoint a line, a JSON object: its `url`, its `host`, what stands before that (`front`) and the address refused there
before for its name (`known`, "" for none), where DOT_NAME alone is asked, if it is one of a dot name. COMMAND takes the file of
the addresses it asks as `-l` and prints a JSON line for each that is refused, with the address as `input`; these are printed.
The endpoints left are written to LEFT, those among them whose server refuses every such name to RULED instead, and the hosts
that are not left to UNSEEN."""
import json
import subprocess
import sys


def write(path, lines):
    with open(path, "w", encoding="utf-8") as f:
        f.writelines(line + "\n" for line in lines)


def main(fronts, names, dot_name, left_to, ruled_to, unseen_to, *command):
    def refusals(urls, name):
        """Those of `urls` that refuse `name`."""
        write(left_to, [url + name for url in urls])
        done = subprocess.run([*command, "-l", left_to], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, text=True, check=True)
        print(done.stdout, end="", flush=True)
        return {json.loads(reply)["input"].removesuffix(name) for reply in done.stdout.splitlines()}

    with open(fronts, encoding="utf-8") as f:
        lines = [json.loads(line) for line in f]
    held = {x["url"] for x in lines if x["known"].startswith(x["url"] + "/.")}
    ruled = refusals(held, dot_name) if held else set()
    left, refused = [x for x in lines if not x["known"] or x["known"].partition("/.")[0] in ruled], set()
    for name in names.split(","):
        waiting = [x for x in left if x["url"] not in ruled]
        while waiting:
            asked, busy, later = {}, set(), []
            for x in waiting:
                if refused.isdisjoint(x["front"]):
                    if busy.isdisjoint(x["front"]):
                        asked[x["url"]] = x
                        busy.update(x["front"])
                    else:
                        later.append(x)
            if asked and (named := refusals(asked, name)):
                ruled |= refusals(named, dot_name)
                refused.update(*(asked[url]["front"] for url in named - ruled))
            waiting = later
        left = [x for x in left if refused.isdisjoint(x["front"])]
    going = {x["host"] for x in left}
    write(left_to, [x["url"] for x in left if x["url"] not in ruled])
    write(ruled_to, [x["url"] for x in left if x["url"] in ruled])
    write(unseen_to, [host for host in dict.fromkeys(x["host"] for x in lines) if host not in going])


if __name__ == "__main__":
    main(*sys.argv[1:])
