"""What the planner's neutral lenses may say of a text a worker wrote: topology and state, never technique.

Workers write in free text how something was done. The functions here take from such a text only a name the caller
already knows, the user of a `user@host` word unless it looks like a secret, a port, a CVE id, or a member of a fixed
set. None returns the text.

The `planner-chain` lens shows three texts of workers all the same, each under a heading or label of its own: what the
scouts read of a list or a range, the preconditions of accepted findings, and the service a login went over. The planner's session has other sources
that carry workers' text, its digest among them, so leaving it out of a lens does not keep it from the planner."""
from __future__ import annotations

import re
from collections.abc import Mapping

from magi.redaction import looks_like_secret

from .cve import CVE_ID_RE
from .tracks import SURFACES, hostkey, split

PRIVILEGED = frozenset({"root", "administrator", "system"})      # the accounts known without a recorded credential
OTHER = "other"                                                  # the category of a finding no word places
_WORD = re.compile(r"[^\s,;()\[\]{}]+")
_USER = re.compile(r"[A-Za-z0-9_.$-]{1,32}")
_PORT = re.compile(r"(?:\[[^\]]*\]|[^:\[\]]+):(\d{1,5})")

# A title is read for the first category whose words it holds, in this order.
_WORDS = (
    ("authz", r"privesc|privilege\w*|escalat\w*|sudo|suid|idor|authori[sz]\w*|permissions?|access control"),
    ("injection", (r"\w*inject\w*|sqli|xxe|ssrf|deseriali[sz]\w*|traversal|rce|(?:command|code) execution|template|"
                   r"upload|overflow")),
    ("client", r"xss|csrf|cors|csp|clickjack\w*|client-side|break-?out"),
    ("logic", r"logic|workflow|race condition"),
    ("auth", r"authentication|auth bypass|login|session|token|jwt|mfa|sso|passwords?|credentials?"),
    ("config", r"misconfigur\w*|default|exposed|disclos\w*|leak\w*|debug|verbose|hard-?coded|cleartext|backup"),
)
_CATEGORY_PATTERNS = tuple((slug, re.compile(rf"\b(?:{words})\b")) for slug, words in _WORDS)


def account_key(name: str) -> str:
    """`name` as accounts are compared: in lower case, without a `DOMAIN\\` prefix or an `@domain` suffix."""
    return name.strip().rsplit("\\", 1)[-1].split("@", 1)[0].strip(".:").lower()


# What a hop's text says the account it arrived as could do, strongest first. An account's name implies no capability:
# an application account can be called administrator, and reading a file of root's is not a shell.
_CAPABILITIES = (
    ("runs commands", re.compile(r"\b(?:shell|command execution|code execution|rce|remote code|interactive|ssh|winrm|"
                                 r"psexec|wmiexec|terminal)\b")),
    ("writes files", re.compile(r"\b(?:file write|writes? (?:a |any |arbitrary )?files?|overwrite\w*)\b")),
    ("reads files", re.compile(r"\b(?:file read|reads? (?:a |any |arbitrary )?files?)\b")),
)
CAPABILITY_ORDER = tuple(name for name, _ in _CAPABILITIES)
NOT_RECORDED = "capability not recorded"


def capability(text: str | None) -> str | None:
    """The capability that a hop's destination states, as in "root (arbitrary file read)". The hop's `via` must not be
    read for it, since that names what earlier steps produced."""
    low = (text or "").lower()
    return next((name for name, pattern in _CAPABILITIES if pattern.search(low)), None)



def end_parts(text: str | None, hosts: Mapping[str, str], accounts: Mapping[str, str]) -> tuple[str | None, str | None]:
    """The host and the account a free-text endpoint names, as `hosts` and `accounts` show them. The user of a
    `user@host` word may be in neither. An account name counts only there, right after the host or after an `as`."""
    host = user = None
    after = ""                                  # what the previous word was: "host", "as" or ""
    for word in _WORD.findall(text or ""):
        who, at, where = word.rpartition("@")
        shown = hosts.get(hostkey(where).lower())
        if shown is not None and host is None:
            host = shown
            if at and _USER.fullmatch(who) and looks_like_secret(who) is None:
                user = accounts.get(account_key(who), who)
            after = "host"
            continue
        if user is None and after and (name := accounts.get(account_key(word))) is not None:
            user = name
        after = "as" if word.lower() == "as" else ""
    return host, user


def asset(text: str | None, hosts: Mapping[str, str], fallback: str) -> str:
    """The asset a finding is about, as `host[:port]`: the first word of `text` that names a host of `hosts`."""
    for word in _WORD.findall(text or ""):
        shown = hosts.get(hostkey(word).lower())
        if shown is not None:
            port = _PORT.fullmatch(word.split("://", 1)[-1].split("/", 1)[0])
            return f"{shown}:{port.group(1)}" if port else shown
    return fallback


def cve_ids(text: str | None) -> list[str]:
    return list(dict.fromkeys(CVE_ID_RE.findall(text or "")))


def category(title: str | None, scope_item: str | None) -> str:
    """A finding's category: the slug of the audit surface its row is, else the first whose words its title holds."""
    slug = split(scope_item or "")[1]
    if slug in SURFACES:
        return slug
    low = (title or "").lower()
    return next((c for c, pattern in _CATEGORY_PATTERNS if pattern.search(low)), OTHER)
