"""The extractor's data: the words of the shell, the TLDs, schemes and headers a destination is told by, and the classes
of tools the readers and guards look up. Data only; what is decided by it lies in the sibling modules and the guards.

A table that names tools is computed at import from the tool rows (`specs`, one YAML row a tool). One the rows cannot
say is a literal here."""
from __future__ import annotations

import enum
import re
from collections.abc import Callable
from typing import NamedTuple

from magi.exec.extract.specs import Row, rows

_ROWS = rows()


def _names(test: Callable[[Row], bool]) -> frozenset[str]:
    """The names of the rows `test` holds for."""
    return frozenset(n for r in _ROWS if test(r) for n in r.names)


def _classed(of: str) -> frozenset[str]:
    """The names of the rows in class `of` unconditionally."""
    return _names(lambda r: of in r.classes)


def _per[V](value: Callable[[str, Row], V | None]) -> dict[str, V]:
    """name -> what `value` makes of the name and its row, where that is not None."""
    return {n: v for r in _ROWS for n in r.names if (v := value(n, r)) is not None}


# A `setting` slot's value (ssh's `-o`): its key, then `=` or blanks, then what the key is set to.
SETTING = re.compile(r"\s*([A-Za-z][\w.]*)\s*(?:=\s*|\s+)(.*)", re.DOTALL)
# Network tools whose row lists every option that takes no value, as the pod's binaries document them. An option it does
# not list consumes the token after it, which is still a destination when it is a dotted host name.
NET_TOOLS = _names(lambda r: r.by == "flags")
# How a name ends that is never a destination: a reserved TLD (RFC 2606) resolves nowhere, and a reverse zone holds no
# host, but the names a resolver is asked for. Not all of `.arpa`: `home.arpa` has hosts.
RESERVED_TLDS = (".example", ".invalid", "in-addr.arpa", "ip6.arpa")
# URL schemes whose authority is no network host: a file, a bucket, a browser's own page, a resource an MCP server
# lists. A compound scheme reads as its last part, its transport (`git+file`).
NON_NETWORK_SCHEMES = frozenset({"file", "s3", "s3a", "s3n", "gs", "gcs", "az", "memory", "chrome", "chrome-extension",
                                 "moz-extension", "resource"})
# URL schemes whose authority is a host. Outside a tool's own URL argument a URL names a host only under one of these,
# or under a compound scheme that holds one and ends in none of the above (`svn+ssh`): `myapp://cb` is free text.
NETWORK_SCHEMES = frozenset({
    "http", "https", "ws", "wss", "ftp", "ftps", "sftp", "scp", "ssh", "telnet", "telnets", "tftp", "gopher", "dict",
    "ldap", "ldaps", "smb", "smb2", "cifs", "nfs", "afp", "webdav", "dav", "davs", "rtsp", "rtsps", "rtmp", "rtmps",
    "mms", "sip", "sips", "xmpp", "irc", "ircs", "imap", "imaps", "pop", "pop3", "pop3s", "smtp", "smtps", "nntp",
    "nntps", "news", "snmp", "git", "svn", "hg", "rsync", "redis", "rediss", "memcached", "mongodb", "mysql",
    "mariadb", "postgres", "postgresql", "mssql", "sqlserver", "oracle", "db2", "cassandra", "couchdb", "amqp",
    "amqps", "mqtt", "mqtts", "kafka", "nats", "stomp", "zookeeper", "etcd", "consul", "tcp", "udp", "tls", "ssl",
    "grpc", "grpcs", "socks", "socks4", "socks4a", "socks5", "socks5h", "proxy", "vnc", "rdp", "ipp", "ipps", "coap",
    "coaps", "dns", "ntp", "rmi", "iiop", "corbaloc", "t3", "t3s", "ajp", "jdbc", "webcal", "docker"})
# Lab and internal suffixes: a dotted name under one is auto-scopable (`exec/scope.py::auto_scopable`).
LAB_TLDS = frozenset({"htb", "thm", "local", "localdomain", "lan", "internal", "intranet", "corp", "home",
                      "lab", "labs", "offsec", "ctf", "pwn", "box", "vm"})
# In free text a dotted token is a hostname only when its last label is one of these, a country code or a TLD of
# scope.in: `http.server` is none. In a host position (a URL, `/dev/tcp`, a tool's host argument) any name is one.
KNOWN_TLDS: set[str] = {*LAB_TLDS, *"""
    com net org io dev app ai me co info biz xyz tech online site cloud gov edu mil int arpa onion test pro shop
    store live news blog wiki mobi name tv fm ws cc to ly sh gg page run zone network systems services solutions
    security digital group team email cash bank""".split()}  # noqa: SIM905
# Delegated two-letter country-code TLDs (IANA root zone). A two-letter label outside it (`math.pi`) is code, not a host.
CC_TLDS = frozenset("""
    ac ad ae af ag ai al am ao aq ar as at au aw ax az ba bb bd be bf bg bh bi bj bm bn bo bq br bs bt bv bw by bz ca cc
    cd cf cg ch ci ck cl cm cn co cr cu cv cw cx cy cz de dj dk dm do dz ec ee eg er es et eu fi fj fk fm fo fr ga gb gd
    ge gf gg gh gi gl gm gn gp gq gr gs gt gu gw gy hk hm hn hr ht hu id ie il im in io iq ir is it je jm jo jp ke kg kh
    ki km kn kp kr kw ky kz la lb lc li lk lr ls lt lu lv ly ma mc md me mg mh mk ml mm mn mo mp mq mr ms mt mu mv mw mx
    my mz na nc ne nf ng ni nl no np nr nu nz om pa pe pf pg ph pk pl pm pn pr ps pt pw py qa re ro rs ru rw sa sb sc sd
    se sg sh si sj sk sl sm sn so sr ss st su sv sx sy sz tc td tf tg th tj tk tl tm tn to tr tt tv tw tz ua ug uk um us
    uy uz va vc ve vg vi vn vu wf ws ye yt za zm zw""".split())  # noqa: SIM905
FILE_EXT = {
    "md", "txt", "py", "sh", "json", "yaml", "yml", "xml", "html", "htm", "js", "ts", "css", "log", "conf", "cfg", "ini",
    "toml", "csv", "tsv", "pdf", "png", "jpg", "jpeg", "gif", "svg", "zip", "tar", "gz", "tgz", "bz2", "xz", "7z", "rar",
    "jar", "war", "class", "exe", "dll", "so", "bin", "db", "sqlite", "nse", "rb", "pl", "php", "go", "rs", "c", "h", "cpp",
    "java", "kt", "lua", "ps1", "bat", "vbs", "asp", "aspx", "jsp", "lst", "dic", "pcap", "pcapng", "key", "pem", "crt",
    "cer", "pub", "der", "ovpn", "gpg", "env", "lock", "sql", "bak", "old", "tmp", "swp", "orig", "patch", "diff", "nmap",
    "gnmap", "sarif", "sast", "req", "burp", "msf", "rc", "hcl", "tf", "sum", "mod", "whl", "egg", "deb", "rpm", "apk",
    "ipa", "img", "iso", "service", "socket", "timer", "pid", "out", "err", "cast", "sess", "cookie", "hash",
    "wav", "mp3", "ogg", "flac", "m4a", "mp4", "webm", "mkv", "avi",
    "cookies", "har", "headers", "resp", "jsonl", "ndjson", "p12", "pfx", "jks", "csr", "xsl", "kdbx", "map", "mo",
}
# The command that runs a program file of an extension, which a pane shows for a client that is one (`psexec.py`).
SCRIPT_RUNNERS = {"py": "python", "rb": "ruby", "pl": "perl", "jar": "java"}
# Request headers whose value says who asks: an address in one is no destination but text sent to the URL's host.
# `Host:` is not among them: in a request kept in a file it names where a tool sends it.
SPOOF_HEADERS = ("x-forwarded-for", "x-real-ip", "x-originating-ip", "x-client-ip", "x-remote-addr", "true-client-ip",
                 "cf-connecting-ip", "forwarded", "user-agent")
# Bash's reserved words (but `in`, `[[`, `]]` and `coproc`): what a command's word list opens or closes a compound with.
KEYWORDS = frozenset({"if", "then", "elif", "else", "fi", "do", "done", "while", "until", "for", "select", "case",
                      "esac", "{", "}", "!", "time", "function"})
# Keywords a command word may follow (`if nc h 80`, `! grep x f`, `time curl …`).
LEAD_KEYWORDS = frozenset({"!", "if", "then", "elif", "else", "do", "while", "until", "time"})
# Keywords that open a compound, each with the keyword that closes it, and the keywords that close one.
OPENERS: dict[str, str] = {"if": "fi", "while": "done", "until": "done", "for": "done", "select": "done",
                           "case": "esac", "{": "}"}
CLOSERS = frozenset(OPENERS.values())
# Openers whose words up to the separator are the compound's own and no command (`for h in a b`, a `case`'s word).
COMPOUND_HEADS = frozenset({"for", "select", "case"})
# Commands not read as writing to the pipe a compound's output goes down (`shell.pipe_writers`). `cd -` and a `cd`
# through CDPATH do print the directory they enter, and are not read so either.
SILENT_COMMANDS = frozenset({":", "true", "false", "[", "[[", "test", "read", "cd", "chdir", "shift", "unset", "wait",
                             "sleep", "exit", "return", "break", "continue"})
# Builtins before which a prefix assignment may stay set in the shell (POSIX special builtins, declarations).
KEEPS_PREFIX = frozenset({":", ".", "source", "eval", "export", "readonly", "set", "shift", "exec", "trap", "unset",
                          "return", "exit", "times", "break", "continue", "local", "declare", "typeset"})
DECLARERS = frozenset({"export", "declare", "typeset", "local", "readonly"})
# Builtins that run the command or builtin named after them (`command x`, `builtin x`).
COMMAND_BUILTINS = frozenset({"command", "builtin"})
# Bash's own command words that have no row, as they reach nothing.
BUILTINS = frozenset({
    "[[", "]]", "coproc", "esac", "in", ":", "[", "alias", "bg", "bind", "break", "caller", "cd", "compgen", "complete",
    "compopt", "continue", "declare", "dirs", "disown", "enable", "export", "false", "fc", "fg", "getopts", "hash",
    "help", "history", "jobs", "let", "local", "mapfile", "popd", "pushd", "pwd", "readarray", "readonly", "return",
    "set", "shift", "shopt", "suspend", "test", "times", "true", "typeset", "ulimit", "umask", "unalias", "unset", "wait"})
# Builtins that set every variable they name to a value the line does not show (`mapfile H < f`, `getopts o H`).
OPAQUE_SETTERS = frozenset({"mapfile", "readarray", "getopts"})
# Bash's operators: a separator ends a simple command, a redirection gives it a file to write (`WRITE_REDIRS`) or read.
SEPARATORS = frozenset({";", "&", "&&", "||", "|", "|&", "(", ")", ";;"})
WRITE_REDIRS = frozenset({">", ">>", ">|", "&>", "&>>", ">&", "<>"})
REDIRS = WRITE_REDIRS | frozenset({"<", "<&", "<<", "<<-", "<<<"})
OPS = tuple(sorted(SEPARATORS | REDIRS, key=len, reverse=True))   # longest first: the lexer takes the longest match
# Commands whose arguments are text, patterns, local files or program names: a destination named only there is
# mentioned, not contacted. One that prints under a variant alone (`sed -n`, `command -v`) mentions only under it
# (`walk.only_mentions`).
MENTION_TOOLS = _names(lambda r: any(g.under("printer") for g in (r, *r.variants)))
# One plain word, with no option, blank, quote, expansion or glob in it: a mention command reads it as one operand
# however it expands the variable that holds it (`walk._Prints.aside`).
PLAIN_VALUE = re.compile(r"[\w./:@%=,~][\w./:@%=,~+-]*")
# A redirection target that may configure the system or a tool, or cannot be read off the line: a write there can
# re-route a later connection, so its line only mentions nothing. A write is refused by `CONFIG_FILES` instead.
CONFIG_TARGET = re.compile(r"/etc/|\$|(?:^|/)\.(?![./]|$)|^~")
# The tool configurations a line may write only from its own text (`files.config_writes`), besides every path under
# /etc/: the endings of their paths, a directory's with "/".
CONFIG_FILES = (".curlrc", ".wgetrc", ".netrc", ".ssh/config", ".ssh/known_hosts", ".ssh/authorized_keys",
                ".proxychains/", ".bashrc", ".zshrc", ".zshenv", ".profile", ".bash_profile", ".gitconfig",
                ".docker/config.json")
# Commands that run their arguments, joined, as a command line (`eval`).
ARGUMENT_RUNNERS = frozenset({"eval"})
# The builtins that change the directory the commands after them run in (`walk.Line.runs` follows them).
CHDIRS = frozenset({"cd", "chdir", "pushd", "popd"})


# The commands that run a command line they are given in a shell of this machine (`sh -c`, `env -S`, `tmux`, `eval`).
INLINE_RUNNERS = _names(lambda r: any(s.kind == "line" and s.where == "here" and s.shell in ("sh", "cmd")
                                      for s in r.slots()))
# Interpreter -> the positional `${n}` by which its inline program reads the first argument after it, where that is not
# `${1}`: `node -e '…' a` reads `a` as `${0}`.
INLINE_FIRST_POSITIONAL: dict[str, int] = _per(
    lambda _n, r: next((s.first for s in r.options.values() if s is not None and s.first is not None), None))
# Database clients whose database is a file of the pod, their first operand: the statements they are given act on it.
FILE_DB_CLIENTS = _names(lambda r: len(r.operands) == 1 and r.operands[0].kind == "file" and r.operands[0].role == "data"
                         and not r.operands[0].repeat)


class OptionSyntax(NamedTuple):
    """How a tool reads an option word (`shell.option_of`)."""
    clusters: bool = True                   # a single-dash word is a cluster of letters (`-sKcfg`), else one option (`-rate`)
    prefixes: bool = False                  # a long option may be given as any prefix of its name (`--outp`)
    whole: frozenset[str] = frozenset()     # with `prefixes`: the options whose own name a longer one starts with (`--tag`)


# Tool -> how it reads its options, where that is not getopt with its long options spelled out (`OptionSyntax()`).
OPTION_SYNTAX: dict[str, OptionSyntax] = _per(
    lambda _n, r: OptionSyntax(clusters=r.syntax == "gnu", prefixes=r.syntax == "gnu" or r.prefixes,
                               whole=frozenset(r.whole))
    if r.syntax in ("gnu", "words", "powershell") else None)
# Network tools: each row that may contact a host or reads its targets from a file. A per-item runner (`xargs -a`) is
# none: the command it runs contacts.
NETWORK = _names(lambda r: bool(r.reaches) or any(s.kind in ("host", "url") or s.forms or s.role in ("list", "config")
                                                  for s in r.slots())) - _classed("fan-out")
# Commands whose input, list or configuration files name destinations (`files.run_files`), a `while read` loop's `done`
# among them.
LIST_READERS = _names(lambda r: r.stdin == "list" or any(s.role in ("list", "config") for s in r.slots())) | {"done"}
# Commands whose arguments or input another machine receives or runs: a request's body, a remote client's command, a
# database client's statements.
SENDERS = _names(lambda r: r.stdin in ("sent", "raw") or any(s.kind == "sent" or s.kind == "line" and s.where != "here"
                                                    for s in r.slots()))
# Options whose value a tool logs in with, where no row lists the option: a file read into one (`-p "$(cat pw)"`) is
# data and names no destination (`files.run_files`).
CREDENTIAL_OPTS = frozenset({"-U", "--user", "--username", "-p", "-P", "--password", "--pass", "--passwd", "-H",
                             "--hash", "--hashes", "-hashes", "-k", "--key", "--aes-key", "--aesKey", "-aesKey"})


class Reader(enum.Enum):
    """Who reads a text, which says in which language its characters are read (`walk.Line.candidates`)."""
    EXEC = "exec"            # the line an exec call hands bash
    SCRIPT = "script"        # a script's content: what it prints or sets, the line that runs or sources it reads
    TYPED = "typed"          # a line typed into a session, which some shell reads
    PROGRAM = "program"      # an interpreter's source
    CONTENT = "content"      # text nothing parses as commands: a file's content, a display field, a pane row


# Commands that pass a file's every line through to their output, so what they read is what a pipe feeds onward.
PASS_THROUGH = _classed("pass-through")
