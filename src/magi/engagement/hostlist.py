"""The one reading of a list of hosts the operator hands over: a plain list with one host, address or URL a line, or a
CSV whose first line names its columns, of which one is read.

A command's answer reaches the audit trail, so a refusal names a line by its number and never by its text. A CSV that is
refused whole names its columns."""
from __future__ import annotations

import csv
import io
import re
from collections.abc import Iterable, Iterator
from typing import NamedTuple

from pydantic import ValidationError

from magi.addresses import address, host_of, network, reached, special

from .models import ScopeEntry

COLUMNS = ("host", "hostname", "domain", "name", "url", "ip", "address")     # the first that holds hosts is read
DELIMITERS = ",;\t"
_QUOTED = re.compile(rf'(?<![^{DELIMITERS}])"(?:[^"]|"")*"?')      # a quoted cell of a line, to its end when left open
LIST_MAX = 32_000_000                 # bytes of a list read: a wide CSV of thousands of hosts


class HostList(NamedTuple):
    """What a list gave."""
    hosts: dict[str, int]              # each host -> the line that named it first
    duplicates: int                    # how many lines named a host again
    refused: list[tuple[int, str]]     # the lines not read as a host, with why
    column: str                        # the CSV column read, "" for a plain list


def _host(text: str) -> tuple[str, str]:
    """The host `text` names and "", or "" and why a `host` entry cannot hold it. Text with an `@` and no scheme is an
    account: the domain after it is no host the client listed."""
    if not text:
        return "", "blank"
    net = network(text)
    host = host_of(text) if net is None else str(net.network_address)
    if host is None or ("@" in text and "://" not in text):
        return "", "names no host"
    if (net is not None and net.num_addresses > 1) or reached(host):
        return "", "a range: declare it as a cidr entry"
    if "*" in host:
        return "", "a wildcard: declare it as a domain entry"
    if (addr := address(host)) is not None and special(addr):
        return "", "a special address (loopback, link-local, unspecified, multicast or reserved): never a target"
    if addr is None and not any(c.isalpha() for c in host.rpartition(".")[2]):
        return "", "no address"                       # a hostname's last label holds a letter
    try:
        return ScopeEntry(kind="host", value=host).value, ""
    except ValidationError:
        return "", "no address or dotted host name"


def _taken(cells: Iterable[tuple[int, str]], column: str) -> HostList:
    hosts: dict[str, int] = {}
    refused: list[tuple[int, str]] = []
    duplicates = 0
    for line, cell in cells:
        host, why = _host(cell)
        if why:
            refused.append((line, why))
        elif host in hosts:
            duplicates += 1
        else:
            hosts[host] = line
    return HostList(hosts, duplicates, refused, column)


def _lines(data: bytes) -> io.TextIOWrapper:
    return io.TextIOWrapper(io.BytesIO(data), encoding="utf-8-sig", errors="replace", newline="")


def _records(data: bytes, delimiter: str) -> Iterator[tuple[int, list[str]]]:
    """Each record of a CSV that is not blank, with the line it begins on. Strict: a quote left open is refused, not
    read as one cell that swallows the lines after it."""
    reader = csv.reader(_lines(data), delimiter=delimiter, strict=True)
    line = 1
    try:
        for row in reader:
            if any(c.strip() for c in row):
                yield line, row
            line = reader.line_num + 1
    except csv.Error as e:
        raise ValueError(f"the CSV does not read from line {line}: {e}") from None


def read(data: bytes, column: str = "") -> HostList:
    """The hosts of list `data`. Without `column`, a CSV is read by the first of COLUMNS of which at least half the
    cells are hosts. ValueError for a file that does not read or has no such column."""
    if b"\0" in data:
        raise ValueError("not a text file: a plain list or a CSV is read")
    first = next((s for ln in _lines(data) if (s := ln.strip())), None)
    if first is None:
        raise ValueError("the file is empty")
    delimiter = max(DELIMITERS, key=_QUOTED.sub("", first).count)
    if not (column or first.strip('"').lower() in COLUMNS or (delimiter in first and not _host(first)[0])):
        return _taken(((n, s) for n, ln in enumerate(_lines(data), 1) if (s := ln.strip())), "")
    records = _records(data, delimiter)
    header = [h.strip() for h in next(records, (1, []))[1]]
    names = [h.lower() for h in header]
    wanted = [names.index(n) for n in ((column.strip().lower(),) if column else COLUMNS) if n in names]
    rows = [(line, [row[i].strip() if i < len(row) else "" for i in wanted]) for line, row in records]
    for k, i in enumerate(wanted):
        got = _taken(((line, cells[k]) for line, cells in rows), header[i])
        if column or 2 * len(got.refused) <= len(rows):
            return got
    raise ValueError((f"no column {column}" if column else f"no column named {', '.join(COLUMNS)} holds hosts")
                     + f": the file's columns are {', '.join(filter(None, header))}; --column names the one to read")
