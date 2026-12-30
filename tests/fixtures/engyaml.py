"""YAML files as an operator edits them by hand, plain YAML with no header, and the engagements tests build on them.

A test names the pair it wants, `<work>/<owner>` or a short name of `PAIRS`. An engagement comes as the document, as
the `Engagement` model or as a scaffolded directory, which is on the frozen harness configuration (`fixtures.frozen`)
unless the test gives its own."""
import os
import re
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import yaml
from pydantic import TypeAdapter

from magi.engagement.loader import scaffold
from magi.engagement.models import Engagement
from magi.state.modes import Pair

# the pairs most tests want, by a short name
PAIRS = {"lab": Pair("flag-hunt", "lab"), "client": Pair("pentest", "client"), "bugbounty": Pair("bug-bounty", "program"),
         "codeaudit": Pair("code-audit", "own"), "osint": Pair("osint", "own")}


def pair(name: str) -> Pair:
    """The pair of `name`: a short name of `PAIRS`, else `<work>/<owner>`."""
    return PAIRS[name] if name in PAIRS else TypeAdapter(Pair).validate_python(tuple(name.split("/")))


def load_yaml(path) -> Any:
    return yaml.safe_load(Path(path).read_text())


def dump_yaml(path, doc: Any) -> None:
    Path(path).write_text(yaml.safe_dump(doc))


@contextmanager
def edit_yaml(path):
    """The parsed YAML file at `path`, written back when the block ends."""
    doc = load_yaml(path)
    yield doc
    dump_yaml(path, doc)


@contextmanager
def saved_anew(path):
    """As `edit_yaml`, the file's mtime moved 1 ms past the one it had: a reader that keeps the file by its mtime
    (`HarnessFile`) reads it again even on a coarse clock."""
    st = Path(path).stat()
    with edit_yaml(path) as doc:
        yield doc
    os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns + 1_000_000))


def names_key(refusal: str, *parts: str) -> bool:
    """Whether a loader's refusal names each part of a key (`roles`, `assistant`) as a word of its own."""
    return all(re.search(rf"(?<!\w){re.escape(p)}(?!\w)", refusal) for p in parts)


def doc_of(d) -> dict:
    return load_yaml(Path(d) / "engagement.yaml")


@contextmanager
def edit_doc(d):
    """The parsed engagement.yaml of `d`, written back when the block ends. A section it does not hold reads as empty,
    and one left empty is not written."""
    with edit_yaml(Path(d) / "engagement.yaml") as doc:
        lacked = [name for name in ("scope", "pod", "roe") if name not in doc]
        doc.update({name: {} for name in lacked})
        yield doc
        for name in lacked:
            if doc.get(name) == {}:
                del doc[name]


def text_of(d) -> str:
    """The raw engagement.yaml text of `d`, for before/after-unchanged checks."""
    return (Path(d) / "engagement.yaml").read_text()


def amend_engagement(d, **sections):
    """Set top-level sections of `d`'s engagement.yaml, a callable value getting the section as it is; returns `d`."""
    with edit_doc(d) as doc:
        for name, value in sections.items():
            doc[name] = value(doc.get(name)) if callable(value) else value
    return d


def set_pair(d, name: str) -> None:
    """`d`'s engagement.yaml says the pair `name`; its ledger keeps the one it records."""
    with edit_doc(d) as doc:
        doc.update(pair(name)._asdict())


def set_scope(d, *hosts: str) -> None:
    """`d`'s engagement.yaml scope: exactly these hosts."""
    with edit_doc(d) as doc:
        doc["scope"] = {"in": [{"kind": "host", "value": h} for h in hosts]}


def with_provided_credential(d, secret_file: str = "creds/jdoe.password", **entry) -> None:
    """`d`'s engagement.yaml provides one credential, `jdoe`, whose secret file is not written."""
    with edit_doc(d) as doc:
        doc.setdefault("roe", {})["provided_credentials"] = [{"username": "jdoe", "secret_file": secret_file, **entry}]


def role_chain(d, role: str, binding: str, *fallback: str) -> None:
    """`d`'s engagement.yaml gives `role` a chain of its own: `binding`, then `fallback`."""
    with edit_doc(d) as doc:
        doc["roles"] = {role: {"binding": binding, "fallback": list(fallback)}}


def engagement_doc(type_: str = "lab", slug: str = "x", **doc: Any) -> dict:
    """The engagement.yaml document of a `type_` engagement; `doc` is its other keys as written."""
    return {"slug": slug, **pair(type_)._asdict(), **doc}


def engagement_model(type_: str = "lab", slug: str = "x", **doc: Any) -> Engagement:
    """The `Engagement` of `engagement_doc`; nothing is in scope unless `doc` says so."""
    return Engagement.model_validate(engagement_doc(type_, slug, **doc))


def engagement(type_: str = "lab", mode: str | None = None, *, hosts=("10.0.0.5",), slug: str = "e",
               **extra) -> Engagement:
    """An engagement of `type_` with `hosts` in scope; `extra` sets or replaces top-level engagement.yaml keys."""
    doc = {"scope": {"in": [{"kind": "host", "value": h} for h in hosts]}}
    return engagement_model(type_, slug, **doc | ({"mode": mode} if mode else {}) | extra)


def acme_engagement(**pod) -> Engagement:
    """A client engagement with an entry of every common kind in scope and two hosts out of it; `pod` is its pod
    settings."""
    return engagement_model("client", "acme", mode="supervised", pod=pod, scope={
        "in": [{"kind": "cidr", "value": "10.10.0.0/24"}, {"kind": "host", "value": "10.20.0.5"},
               {"kind": "domain", "value": "*.acme.test"}, {"kind": "url", "value": "https://portal.acme.test/app"},
               {"kind": "host", "value": "www.acme-partner.test"}],
        "out": [{"kind": "host", "value": "legacy.acme.test"}, {"kind": "host", "value": "10.10.0.250"}]})


def new_engagement(d, slug: str, type_: str, mode: str | None = None, *, cfg: dict | None = None, **kw: Any) -> Path:
    """`d` scaffolded as the `type_` engagement `slug`, on the frozen harness configuration unless `cfg` is given."""
    from fixtures.frozen import frozen_cfg  # `frozen` reads its YAML through this module

    return scaffold(d, slug, *pair(type_), mode=mode, cfg=frozen_cfg() if cfg is None else cfg, **kw)


def scaffolded(tmp_path, type_, mode, **sections) -> Path:
    """A scaffolded engagement directory `tmp_path/e` with `sections` set. It names no checklist unless `sections`
    gives one, so the content's method opens no declared facet."""
    return amend_engagement(new_engagement(tmp_path / "e", "e", type_, mode), **{"checklists": [], **sections})


def scoped(tmp_path, entries, *, mode="supervised", type_="lab", out=()) -> Path:
    """A scaffolded engagement whose scope.in / scope.out are the given `(kind, value)` entries."""
    return scaffolded(tmp_path, type_, mode, scope={"in": [{"kind": k, "value": v} for k, v in entries],
                                                    "out": [{"kind": k, "value": v} for k, v in out]})


def with_provided(d, *entries, secret="S3cret-pw\n") -> Path:
    """`d`'s engagement.yaml provides exactly `entries`, each secret file written holding `secret`; returns `d`."""
    (d / "creds").mkdir(exist_ok=True)
    for e in entries:
        (d / e["secret_file"]).write_text(secret)
    return amend_engagement(d, roe={"provided_credentials": list(entries)})
