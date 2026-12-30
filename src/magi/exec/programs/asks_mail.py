"""The mail census of a domain: `python3 -I asks_mail.py DOMAIN RESOLVERS RATE ASKED PROGRAM NAMES ZONES EXCLUDED FACTS TABLE` asks
RESOLVERS at RATE for the MX, the SPF, the DMARC policy and the DKIM keys of DOMAIN, by the function `ask` of PROGRAM
(`asks_dns.py`). NAMES holds DOMAIN, unless the scope excludes it, and the names its DKIM selectors stand at, ZONES the domain
it was registered under, and no name a pattern of EXCLUDED matches is asked for. It writes the records to FACTS, one
JSON object that repeats ASKED (`inside` where the run holds an internal name, else `outside`), and to TABLE
what was not answered. Where nobody replies to the first question the run fails."""
import json
import re
import runpy
import sys
from pathlib import Path

MOST = 20           # the DKIM selectors asked for


def main(domain, resolvers, rate, asked, program, *given):
    files = [Path(x) for x in given]
    names, zones, shut = [x.read_text().splitlines() for x in files[:3]]
    above, missed, gone = dict(z.split("\t") for z in zones).get(domain, ""), [], set()
    dig = runpy.run_path(program)["ask"]

    def ask(what, name, record="TXT"):
        """The records of a name, none where it has none, and None where no resolver says."""
        out = any(re.fullmatch(x, y) for x in shut for y in (name, name.removeprefix("_dmarc.")))
        why, _, records = ("the scope excludes it", "", None) if out else dig(name, record, resolvers, 1 / int(rate))
        gone.update([name] if why == "NXDOMAIN" else [])
        missed.extend(["%s (%s)" % (what, why)] if records is None else [])
        return records

    def texts(what, name):
        """A TXT record as its owner wrote it: its strings joined, what dig escapes read back."""
        told = ask(what, name)
        joined = [] if told is None else ["".join(re.findall(r'"((?:[^"\\]|\\.)*)"', x)) for x in told]
        return None if told is None else [
            re.sub(r"\\(\d\d\d|.)", lambda m: chr(int(m[1])) if len(m[1]) == 3 else m[1], x) for x in joined]

    if domain not in names:
        return
    mx = ask("MX", domain, "MX")
    if missed == ["MX (no reply)"]:
        sys.exit("no resolver replied")
    spf = texts("SPF", domain)
    # the policy that holds (RFC 9989, 4.10): the one valid record of the seed, else of the last name above it that has one, up
    # to psd=n or the registered domain, over seven labels at most; else what the seed shows
    labels, dmarc, of = domain.split("."), [], domain
    walk = range(max(1, len(labels) - 7), len(labels) - above.count(".")) if above else []
    for at in [domain] + [".".join(labels[n:]) for n in walk]:
        told = texts("DMARC" if at == domain else "DMARC of " + at, "_dmarc." + at)
        if told is None:
            dmarc, of = None, domain
            break
        valid = [x for x in told if re.match(r"[vV]\s*=\s*DMARC1\s*(;|$)", x)]
        if len(valid) == 1:
            dmarc, of = valid, at
            if at == domain or re.search(r";\s*psd\s*=\s*n\s*(;|$)", valid[0], re.IGNORECASE):
                break
        elif at == domain:
            dmarc = valid or [x for x in told if re.match(r"v\s*=\s*DMARC", x, re.IGNORECASE)]
    selectors = [x for x in names if x != domain]
    dkim = {x: texts("DKIM " + x.rpartition("._domainkey.")[0], x) for x in selectors[:MOST]}
    if selectors[MOST:]:
        missed.append("%d DKIM selectors (past the first %d)" % (len(selectors[MOST:]), MOST))
    line = {"mail-of": domain, "asked": asked, "state": "no answer" if mx is None else "gone" if domain in gone else "exists",
            "mx": mx, "spf": spf and [x for x in spf if re.match(r"v=spf1( |$)", x, re.IGNORECASE)], "dmarc": dmarc, "dmarc_of": of,
            "under": above if above != domain else "", "dkim": dkim}
    files[3].write_text(json.dumps(line) + "\n")
    files[4].write_text("host\tanswered\tunanswered\n%s\t%s\t%s\n" % (domain, "" if dmarc is None else "resolvers", ",".join(missed)))


if __name__ == "__main__":
    main(*sys.argv[1:])
