"""Ledgers of a run that got somewhere: findings with a checked proof, secrets, and links that name their ends."""
from typing import Any

from fixtures.ledger_seed import as_worker, finding_event, proof_checked, session_says

from magi.state import footholds as FH
from magi.state import models as M


def finding(s, name: str, *, on: str, severity: str = "high", verdict: str | None = "accept", grade: str = "effect", **fields: Any) -> str:
    """A finding with a checked proof, reviewed unless `verdict` is None; its id."""
    proof = {"kind": "evidence_file", "ref": f"evidence/{name}.txt", "marker": "seen here", "observed": "the flaw was seen to work"}
    made = finding_event(on, name, name, severity, proof=proof, **fields)
    s.apply(made)
    proof_checked(s, made["draft"], proof, grade=grade)
    fid = s.state["findings"][-1]["id"]
    if verdict:
        s.apply({"kind": "finding.review", "id": fid, "verdict": verdict})
    return fid


def secret(s, ref: str, user: str, on: str, **fields: Any) -> dict:
    s.apply({"kind": "cred.set", "cred": ref, "type": "password", "found_on": on, "username": user, **fields})
    return {"credential": ref}


def at(host: str, level: str, service: str = "", account: str | None = None) -> dict:
    return {"host": host, "level": level, **({"service": service} if service else {}), **({"account": account} if account else {})}


def link(s, via: str, end: dict, start: Any = None, *, by: str = "worker:w1", **fields: Any) -> None:
    """A link as a session's tool records it: the right of an account's level with it."""
    texts = FH.end_text(_model(start)), FH.end_text(_model(end))
    if end.get("level") in FH.RANK and "/" not in end["host"]:
        as_worker(s, session_says({"administers": "admin", "runs": "runs", "logs-in": "opened"}[end["level"]], end["host"],
                                  accounts=[end["account"]], link=(*texts, via), **{its: fields[k] for k, its in (("finding", "finding"), ("credential", "cred")) if k in fields},
                                  **({"service": end["service"], "place": "service"} if end.get("service") else {})), by)
    as_worker(s, {"kind": "chainlink", "from": texts[0], "to": texts[1], "via": via, "status": "confirmed", "end": end,
                  **({"start": start} if start else {}), **fields}, by)


def _model(end: Any):
    return end if end is None or isinstance(end, str) else (M.LinkEnd if "host" in end else M.SecretEnd if "credential" in end else M.EffectEnd)(**end)
