"""A scope check built from short entries, and what the scope reader takes from a text. See
`docs/architecture/scope.md`."""
from collections.abc import Iterable

from magi.engagement.models import Names, ScopeEntry
from magi.exec.extract.assembly import assembled, found
from magi.exec.extract.tables import Reader
from magi.exec.extract.trace import Env
from magi.exec.extract.walk import walk
from magi.exec.scope import Addresses, Assessment, RuleSource, ScopeCheck, assess


def destinations(text: str, tlds: set[str], env: Env | None = None, *,
                 reader: Reader = Reader.CONTENT) -> tuple[Addresses, list[str]]:
    """What `text` names as `reader` reads it, its variables traced on top of `env`."""
    return assembled(walk(text), reader, env, tlds)


def assessed(sc: ScopeCheck, text: str, env: Env | None = None, *, reader: Reader = Reader.CONTENT) -> Assessment:
    """All that `sc` decides of `text` as `reader` reads it; `ScopeCheck.verdict` is its first refusal alone."""
    return assess(found(walk(text), reader, env, sc.tlds), sc)


def scope_check(*inside: str, out: Iterable[str] = (), rules: RuleSource = None, names: Names | None = None) -> ScopeCheck:
    """A `ScopeCheck` over `inside` and `out`, each entry written `kind value` ("cidr 10.0.0.0/24", "domain *.a.htb").
    The operator's rules are read from `rules`."""
    def entries(specs: Iterable[str]) -> list[ScopeEntry]:
        return [ScopeEntry(kind=kind, value=value) for kind, value in (s.split(None, 1) for s in specs)]  # type: ignore[arg-type]
    return ScopeCheck.from_entries(entries(inside), entries(out), rules=rules, names=names)
