"""The operator's directory lens, which shows every object and share as recorded, and the summaries of a domain and of a
host's shares, which hold counts and never the name of an object."""
from __future__ import annotations

from collections import Counter

from .. import directory as D
from ..text import on_lines


def domain_summary(d: dict, flags: dict[str, list[dict]]) -> str:
    """Domain row `d` in counts and fixed flags, never a name; `flags` is its `directory.flagged_users`."""
    users = ", ".join(f"{flag} {len(rows)}" for flag, rows in flags.items())
    unconstrained = sum(1 for c in d["computers"] if c.get("unconstrained") is True)
    pki = pki_summary(d)
    return (f"users {len(d['users'])} ({users}), groups {len(d['groups'])}, computers {len(d['computers'])} "
            f"(unconstrained {unconstrained})" + (f"; {pki}" if pki else ""))


def pki_summary(d: dict) -> str:
    """Domain row `d`'s AD CS in counts, never a name; "" when none is recorded."""
    cas, tpls = D.pki_rows(d, "cas"), D.pki_rows(d, "templates")
    if not cas and not tpls:
        return ""
    esc = Counter(e for _kind, _name, ids in D.escalations(d) for e in ids)
    escs = ", ".join(f"{e} {n}" for e, n in sorted(esc.items(), key=lambda x: int(x[0][3:]))) or "none"
    return (f"AD CS: CAs {len(cas)} (web enrollment {sum(c.get('web_enrollment') is True for c in cas)}, "
            f"user-specified SAN {sum(c.get('user_specified_san') is True for c in cas)}), templates {len(tpls)} "
            f"(enabled {sum(t.get('enabled') is True for t in tpls)}, enrollee supplies subject "
            f"{sum(t.get('enrollee_supplies_subject') is True for t in tpls)}), escalations: {escs}")


def shares_summary(r: dict) -> str:
    counts = D.share_counts(r["shares"])
    return f"{counts.pop('shares')} (" + ", ".join(f"{k} {v}" for k, v in counts.items()) + ")"


def _shown(v: object) -> str:
    if isinstance(v, list):
        return ",".join(map(str, v)) or "none"
    return ("yes" if v else "no") if isinstance(v, bool) else str(v)


def _record(r: dict) -> str:
    """The source, confidence and time of a directory or share row's newest record."""
    return f"[{r.get('source') or '-'}, {r['confidence']}, {r['last_updated']}]"


def _object_line(o: dict, tail: str) -> str:
    attrs = " ".join(f"{k}={_shown(v)}" for k, v in o.items() if k not in ("key", "name"))
    return "    " + "  ".join(x for x in (o["name"], attrs, tail) if x)


def _domain_view(d: dict) -> list[str]:
    """One domain with every object. A user in a privileged group, directly or through a nested one, is marked."""
    of, members = Counter(m["member"] for m in d["memberships"]), Counter(m["group"] for m in d["memberships"])
    priv = D.privileged_members(d)
    names = "".join(f" {k}={d[k]}" for k in ("netbios", "sid") if k in d)
    return [f"domain {d['domain']}{names} served by {', '.join(d['hosts']) or '-'} {_record(d)}",
            f"  users {len(d['users'])}:",
            *(_object_line(u, f"member of {of[u['key']]}" + (", privileged-group member" if u["key"] in priv else ""))
              for u in d["users"]),
            f"  groups {len(d['groups'])}:", *(_object_line(g, f"members {members[g['key']]}") for g in d["groups"]),
            f"  computers {len(d['computers'])}:",
            *(_object_line(c, f"member of {of[c['key']]}") for c in d["computers"]),
            f"  memberships {len(d['memberships'])}",
            *(line for kind, label in (("cas", "CAs"), ("templates", "certificate templates"))
              if (rows := D.pki_rows(d, kind))
              for line in (f"  {label} {len(rows)}:", *(_object_line(o, "") for o in rows)))]


def _access_text(a: dict) -> str:
    return a["identity"] + "".join(f" {k}={_shown(a[k])}" for k in ("read", "write") if k in a)


def _shares_view(r: dict) -> list[str]:
    dom = f" ({r['domain']})" if r.get("domain") else ""
    return [f"shares on {r['host']}{dom} {_record(r)}: {shares_summary(r)}",
            *(f"  {s['name']}: " + ("; ".join(map(_access_text, s["access"])) or "no access recorded")
              for s in r["shares"])]


def directory_view(st: dict) -> str:
    doms, shares = st.get("directory") or [], st.get("shares") or []
    if not doms and not shares:
        return "DIRECTORY: nothing recorded"
    return on_lines([f"DIRECTORY {len(doms)} domain(s), shares on {len(shares)} host(s)",
                     *(line for d in doms for line in _domain_view(d)),
                     *(line for r in shares for line in _shares_view(r))])
