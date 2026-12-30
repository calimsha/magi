"""Secrets stay out of the ledger: the gate that refuses a literal secret in a text field, and the reference that is
recorded in place of a credential. The store decides for which owners and which fields the gate is asked."""
from __future__ import annotations

import re
from collections.abc import Mapping

from magi.redaction import looks_like_secret, secret_place

from .refusal import Refused

# A credential reference: a relative pod path under evidence/ or loot/ with no `.` or `..` segment, or `ref:<id>`.
_REF_PATH_RE = re.compile(r"(?:evidence|loot)(?:/(?!\.\.?(?:/|$))[A-Za-z0-9._@+=,-]+)+")
_REF_ID_RE = re.compile(r"ref:[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
_REF_IN_TEXT_RE = re.compile(rf"(?<![\w.-])(?:{_REF_PATH_RE.pattern}|{_REF_ID_RE.pattern})")
REF_MAX = 256
INSTEAD = ("The same text is refused again: write a secret to an evidence file in the pod and pass its path, and an "
           "identifier that is no secret (an etag, a build hash, a generated name) as its first few characters and `…`.")


def secret_gate(owner: str | None, field: str, value: str | None, read: str | None = None, at: str = "") -> None:
    """Refuses a literal secret in `value` and says where it stands; `at` names the text in a field of several. The
    caller asks only for an `owner` that gates secrets."""
    if (place := secret_place(value, read)) is not None:
        raise Refused(f"{field} looks like a literal secret ({place}{at and f', in {at}'}). This engagement's target owner "
                      f"is {owner}: secrets must be references, never inlined. {INSTEAD}")


def is_pod_ref(value: str) -> bool:
    """Whether `value` is a pod path that a reference may name."""
    return len(value) <= REF_MAX and bool(_REF_PATH_RE.fullmatch(value))


def check_ref(field: str, value: str) -> None:
    """Refuses a credential reference that is not `evidence/<path>`, `loot/<path>` or `ref:<id>`."""
    if is_pod_ref(value) or (len(value) <= REF_MAX and _REF_ID_RE.fullmatch(value)):
        return
    raise Refused(f"{field} must be a REFERENCE, never the secret: `evidence/<file>` or `loot/<file>` (a relative pod "
                  "path: letters, digits and ._@+=,- only, no `..`, no spaces) or `ref:<id>` (letters, digits, ._-; "
                  "at most 128). Write the secret to an evidence file in the pod and pass its path.")


def ref_text(value: str) -> str | None:
    """The part of a credential reference that the secret gate reads: the id of a `ref:`, since a path names a file."""
    return value[4:] if value.startswith("ref:") else None


def holds_ref(text: str) -> bool:
    """Whether `text` holds a credential reference anywhere. The path of any evidence file has that shape too."""
    return _REF_IN_TEXT_RE.search(text) is not None


def recorded_creds(st: Mapping) -> dict[str, str | None]:
    """The reference of each credential the ledger names, in the attack chain too, with its recorded username."""
    creds = {c["cred"]: c.get("username") for c in st["cred_approvals"]}
    return creds | {ref: None for link in st["attack_chain"] if (ref := link.get("credential")) and ref not in creds}


def shown_cred(c: Mapping) -> tuple[str, str]:
    """A credential as a brief names it: its reference and `, user <name>`. A malformed reference is withheld, and so is
    an id or a name that looks like a secret."""
    ref = c.get("cred") or ""
    try:
        check_ref("cred", ref)
    except Refused:
        ref = ""
    if (rid := ref_text(ref)) is not None and looks_like_secret(rid) is not None:
        ref = ""
    user = c.get("username")
    return ref or "(reference withheld)", f", user {user}" if user and looks_like_secret(user) is None else ""
