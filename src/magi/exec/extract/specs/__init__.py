"""The tool rows: what each command the scope check knows by name does with its words, one YAML file per tool or family
in this directory (`rows`, `Row`; ADR-0050). `tables.py` computes the readers' tables from them.

Options that many rows share stand once in `common/`, and a row takes them by the file's name (`common: cmdlet`). A key a
model does not know is refused, and a row that does not validate stops the import: a worker's server that cannot read its
rows serves nothing. A row's `examples` are lines that use the tool, with their facts (`tests/test_specs.py`).

The closed lists are `Kind`, `Syntax`, `HostForm`, `Role`, `Class`, `Stdin` and the tests of `When`; a row that needs
more is a change to this module and to ADR-0050."""
from __future__ import annotations

import json
import re
from functools import cache, cached_property
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field

from magi import yamlio

Kind = Literal["host", "url", "argv", "line", "program", "file", "wordlist", "credential", "setting", "process", "path",
               "sent", "text", "number", "random"]
Syntax = Literal["getopt", "gnu", "words", "dos", "powershell", "keyvalue", "find"]
# The forms a slot reads its host in (`hosts.slot_hosts`): any shape, a bare word (`dc01`) included, in a slot of the kind
# `url` one with no scheme too, which the tool itself reads as a host's; `[user@]host:path`; impacket's
# `[[domain/]user[:password]@]host`; a UNC path; the `:` fields `Slot.fields` names; the range of the first two addresses;
# an address or a range behind a `service://`, its `/N` a prefix. Any other spelling is a pattern (`Slot.host`). A `socket` is
# a path of the machine the tool runs on and names no host.
HostForm = Literal["bare", "remote", "target-spec", "unc", "field", "range-pair", "service", "socket"]
Role = Literal["data", "written", "run-shell", "run-program", "run-binary", "executed", "compiled", "list", "config",
               "schedule", "copied-from", "copied-to"]
# `elsewhere`: what it runs may run on another machine, in another root or directory; `apart`: what it runs or does, it does
# on files that are none of the pod's; `filter`: it prints what it reads, rewritten, and runs and contacts nothing; `sweep`:
# it contacts every computer of an AD domain; `installer`: it runs what it fetches; `bulk`: what it deletes, as a
# `deleter`, is more than its line names. What a tool does where it acts (`acts`): a `destroyer` removes or overwrites a store
# or a tree whole, a `stopper` halts or restarts a machine or a service, a `flooder` is run for the load it makes, a `changer`
# creates or changes an object. `own-accounts`: the accounts it logs in with, or acts on, are those that each host it asks
# keeps itself, whatever directory the host is in. How a tool logs in besides: `in-pairs`, the nth account with the nth
# password alone; `own-guesses`, with accounts and passwords that its line does not name; `uncounted`, with what its line
# names, more often than that tells.
Class = Literal["remote-shell", "shell-changer", "online-guesser", "burst", "cracker", "deleter", "signaller", "lister",
                "printer", "filter", "pass-through", "fan-out", "in-shell", "elsewhere", "apart", "by-date", "sweep", "installer",
                "bulk", "destroyer", "stopper", "flooder", "changer", "own-accounts", "in-pairs", "own-guesses", "uncounted"]
# What a tool makes of its standard input. `sent`: another machine runs it (ssh's commands, a database's statements);
# `raw`: bytes it hands to the host it connects to, which are what the line says to that host (nc).
Stdin = Literal["program", "line", "list", "sent", "raw", "schedule", "data"]
Where = Literal["here", "target", "remote"]
Shell = Literal["sh", "cmd", "powershell", "none"]


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True, populate_by_name=True)


class Regex(_Strict):
    """A regular expression a row holds: its text and its flags."""
    re: str
    ignorecase: bool = False
    dotall: bool = False

    def compiled(self) -> re.Pattern[str]:
        return re.compile(self.re, (re.IGNORECASE if self.ignorecase else 0) | (re.DOTALL if self.dotall else 0))


class Slot(_Strict):
    """What an option's value or an operand holds: `kind` says it, and the rest qualify a kind."""
    kind: Kind                             # `number`: digits and dots that are no address (an object identifier)
    forms: tuple[HostForm, ...] = ()
    # of the form `field`: which fields hold a host, per address type (the first field) or, under "", for any
    fields: dict[str, tuple[int, ...]] = Field(default_factory=dict)
    # of a file; of a `wordlist`, `data`: its words name no host where the line places no keyword
    role: Role | None = None
    # of a YAML file: the top-level keys it has to hold, the first that of the block which describes it and which the tool
    # sends to nobody (`yamlio.undescribed`)
    described: tuple[str, ...] = ()
    where: Where | None = None             # where an `argv`, a `line` or a `program` runs
    shell: Shell | None = None             # what reads a `line`
    language: str | None = None            # of a `program`, or of a slot of another kind that holds source (jq's filter: `readings`)
    commands: tuple[str, ...] = ()         # the words of that source the client runs itself (mysql's `source`)
    first: int | None = None               # which positional a program's first argument is
    # of a credential, or of a `cracker`'s guesses; `pair`: an account and its password (`a:b`). Of a setting, `realm`: that of
    # the accounts beside it; `each`: each letter of it is one more password an account is tried with. Of any other, `subject`:
    # the account the tool acts on (`roles.subjects`), in group 1 of `matches` where that has one
    part: Literal["user", "hash", "words", "rules", "pair", "realm", "each", "subject"] | None = None
    # of a credential: its value is a file with one a line; a file where the pod holds it, else one; a file so, else several by commas
    listed: Literal["file", "either", "commas"] | None = None
    holds: Literal["ids", "pattern", "names"] | None = None      # what a `process` slot's words are (`signals`)
    keys: dict[str, Kind] = Field(default_factory=dict)          # of a `setting`: the kind each key holds
    # False: the option takes none, its presence is the fact; "joined": only in its own word (`gawk -o[file]`);
    # "maybe": there, or in the next word that is no option (`nxc --shares [read]`)
    value: bool | Literal["joined", "maybe"] = True
    # an operand repeats, a `line` or an `argv` to the last word; an option takes every word to the next, or so many
    repeat: bool | int = False
    host: Regex | None = None              # group 1 of each match is a host, whatever the kind (`host=db01 user=x`)
    # an operand slot is passed over for a word that does not match, and an option counts as given (`When`) only by a
    # value that does; of a `line`, its group is the line (socat's `EXEC:sh,pty`)
    matches: Regex | None = None
    # what a `wordlist` slot's words fill (ffuf's `FUZZ`), None where the line does not place them; of an option of a
    # `fan-out`, the word the runner's items fill
    keyword: Regex | None = None


class When(_Strict):
    """A class's condition: each test it sets holds of the parsed arguments (`resolve.classed`)."""
    given: tuple[str, ...] = ()            # one of these options is given
    none: tuple[str, ...] = ()             # none of these is
    several: tuple[str, ...] = ()          # these hold more than one value
    first: Regex | None = None             # the first operand, a program, matches
    # the command's words, a blank between them, begin with what matches, to the end of one: the operands up to an option the
    # row does not list, as what follows that one may be its value
    opens: Regex | None = None
    every: Regex | None = None             # every operand matches
    valued: dict[str, Regex] = Field(default_factory=dict)       # one of these options, "" an operand, has a value that matches


class Conditional(_Strict):
    """A class the tool is in under a condition."""
    of: Class = Field(alias="class")
    when: When


class Reach(_Strict):
    """Hosts the tool contacts though its line names none of them, under a condition: that no option names another in their
    place, that its first word is none that stays on this machine."""
    hosts: tuple[str, ...] = Field(min_length=1)
    when: When = When()


class Pin(_Strict):
    """An option that says where the connection of a URL on the same line goes, by the `:` fields of its value: the URL's
    host and port, then the address in their place. An entry with no address there leaves the URL's host as it is."""
    option: str
    host: int
    port: int
    to: int
    any: str = ""                          # what stands for every host or port
    ports: dict[str, str]                  # the port of a URL that spells none, by its scheme
    when: When = When()


class Look(_Strict):
    """The use of the tool that only looks at a host, which the recon guard lets a worker type. An option named neither in
    `options` nor in `values` does more."""
    form: str                              # the line a refusal shows
    options: tuple[str, ...]               # those it may be given, "" for an operand
    values: dict[str, Regex] = Field(default_factory=dict)       # those it may be given with a value matched whole
    needs: str = ""                        # the option such a line gives
    empty: bool = False                    # it gives an empty input, since the tool sends what it reads


class Attack(_Strict):
    """How a `cracker` guesses and what it prints. `by_list`: when its guesses are all the words of the lists its line names, as
    its rules change them. `whole` matches once for each run that went through all its guesses; group 1 of the last match of
    `reached` is how far it came."""
    by_list: When
    whole: Regex
    reached: Regex


class Example(_Strict):
    """A line that uses the tool, with the facts the readers give for it."""
    line: str
    contacts: tuple[str, ...] | None = None                      # by tier (ADR-0040)
    mentions: tuple[str, ...] | None = None
    files: dict[str, tuple[str, ...]] | None = None              # by how it acts on them (`run_files`, "written")
    runs: tuple[str, ...] | None = None                          # the commands it runs
    classes: tuple[Class, ...] | None = None                     # those the commands are in (`resolve.classed`)
    pane: Literal["kept", "changed", "remote"] | None = None     # what it does to its terminal (`session`)
    acts: dict[Class, tuple[Where, ...]] | None = None           # what it does, with where each acts (`acts.acts`)
    subjects: tuple[str, ...] | None = None                      # the accounts it does it to (`acts.Act.on`)


class Grammar(_Strict):
    """What a tool or a variant of it reads: its options and operands, its standard input, the classes it is in."""
    options: dict[str, Slot | None] = Field(default_factory=dict)
    operands: tuple[Slot, ...] = ()
    stdin: Stdin | None = None
    classes: tuple[Class | Conditional, ...] = ()

    @cached_property
    def reads(self) -> tuple[dict[str, Slot], frozenset[str]]:
        """What `arguments` reads words by: its options that take a value, each with its slot, and those that take none."""
        values = {o: s for o, s in self.options.items() if s is not None and s.value}
        return values, frozenset(self.options) - values.keys()

    def under(self, of: Class) -> tuple[When, ...]:
        """The conditions under which the grammar puts the tool in class `of`: an empty one where it does outright."""
        return tuple(c.when if isinstance(c, Conditional) else When() for c in self.classes
                     if (c.of if isinstance(c, Conditional) else c) == of)


class Variant(Grammar):
    """A subcommand or an option that changes the tool's grammar, a flat grammar of its own (`docker exec`, `tmux
    new-session`, `bash -c`), what it makes of its standard input included (`stdin`: none unless it says)."""
    names: tuple[str, ...]


class Row(Grammar):
    """One tool, or a family whose names share every fact; with a `language`, the statements of it that open with a word of
    `names`, each known as `<language>:<word>` (`load`)."""
    names: tuple[str, ...] = Field(min_length=1)
    language: str | None = None
    pattern: Regex | None = None           # the names of a family that has no fixed ones
    syntax: Syntax = "getopt"
    prefixes: bool = False                 # a `words` row takes an option by a prefix of its name
    whole: tuple[str, ...] = ()            # where prefixes are taken: the options a word names whole, never as a prefix
    by: Literal["flags"] | None = None     # "flags": an option it does not list takes the next word; else it takes none
    variants: tuple[Variant, ...] = ()
    reaches: tuple[Reach, ...] = ()
    pins: tuple[Pin, ...] = ()
    looks: Look | None = None
    attack: Attack | None = None
    examples: tuple[Example, ...] = ()

    def has(self, of: Class) -> bool:
        """Whether the tool is in class `of` unconditionally."""
        return of in self.classes

    @cached_property
    def flags(self) -> frozenset[str]:
        """The options that the row or a variant of it lists as taking no value."""
        return frozenset().union(*(g.reads[1] for g in (self, *self.variants)))

    def slots(self) -> list[Slot]:
        """Every slot of the row and its variants, options first."""
        out = [s for s in self.options.values() if s is not None] + list(self.operands)
        for v in self.variants:
            out += [s for s in v.options.values() if s is not None] + list(v.operands)
        return out


HERE = Path(__file__).parent


def _keys(value: object) -> None:
    """Refuse a mapping key that is no string (an option spelled `-1`, `on` or `no` left unquoted)."""
    if isinstance(value, dict):
        for k, v in value.items():
            if not isinstance(k, str):
                raise TypeError(f"key {k!r} is no string: quote it")
            _keys(v)
    elif isinstance(value, list):
        for v in value:
            _keys(v)


def load(directory: Path) -> tuple[Row, ...]:
    """The rows of the YAML files in `directory`, in the order of their file names. ValueError when one does not read or
    validate, when two rows name one command and when there is none."""
    out: list[Row] = []
    seen: dict[str, str] = {}
    for path in sorted(directory.glob("*.yaml")):
        try:
            data = yamlio.load_unique(path.read_text(encoding="utf-8"))
            if isinstance(data, dict) and (common := data.pop("common", None)):       # options of `common/<name>.yaml`, under the row's own
                shared = yamlio.load_unique((HERE / "common" / f"{common}.yaml").read_text(encoding="utf-8"))
                data["options"] = {**shared, **data.get("options", {})}
            if isinstance(data, dict) and (language := data.get("language")):
                data["names"] = [f"{language}:{word}" for word in data.get("names", ())]
            _keys(data)
            row = Row.model_validate_json(json.dumps(data))   # JSON mode: a list is a tuple, nothing is coerced
        except (ValueError, TypeError, OSError, yaml.YAMLError) as e:
            raise ValueError(f"{path.name}: {e}") from e
        for name in row.names:
            if name in seen:
                raise ValueError(f"{path.name}: {name} is also named in {seen[name]}")
            seen[name] = path.name
        out.append(row)
    if not out:
        raise ValueError(f"{directory}: no row (*.yaml)")
    return tuple(out)


@cache
def rows() -> tuple[Row, ...]:
    """The rows of this package (`load`)."""
    return load(HERE)


@cache
def by_name() -> dict[str, Row]:
    """Each command name's row."""
    return {name: row for row in rows() for name in row.names}
