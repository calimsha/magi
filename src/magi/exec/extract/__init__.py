"""Destination extraction from a command line: every host or destination shape a worker command can name.

This docstring is the one list of those shapes; `docs/architecture/scope.md` tells the design. `magi.exec.scope` decides
which extracted destinations are allowed, and `magi.mcp.linecheck` applies the extraction to each text a tool sends to
the pod. It catches the model aiming a tool at the wrong place, not an adversary: a form of ordinary work it misses is
closed by a row or a reader's rule, a form only a deliberate trick produces is a known limit (`docs/security.md`).

Addresses and names:
- A dotted IPv4 quad counts anywhere but where an entry below says no host stands: alone, with its prefix, in a range
  (`10.0.0.1-10.0.0.254`, `10.0.0.1-50`, `10.0.0.*`) or as the two ends of `fping -g`. The `/N` after a URL's or a
  `/dev/tcp` host is its path or port, unless the tool's row says it takes a range there (`service`).
- A tool told to pick its targets at random (`nmap -iR`) is named itself (`assembly.Found.random`).
- A host position is a URL's host, the start of a URL argument with no scheme where its row gives the slot the form `bare`
  (`curl dc01:8080/x`; never in a program's text), a `/dev/tcp` or `/dev/udp` host, the host argument of a network tool, the UNC path of a UNC tool
  (`smbclient //host/share`), an impacket target (`acme/u:pw@dc01`) or what a row's pattern finds (`psql
  host=db01`). An operand its row reads as text, a file or a login is none: only an address or a network written in full
  counts there.
- In a host position alone count the other encodings of an IPv4 address (`127.1`, an integer, hexadecimal, octal; one in
  0.0.0.0/8 is a port or a duration), IPv6 addresses and networks as `magi.addresses.networks` reads them, and a name
  whatever its TLD, a single label or a quad that is no address (`999.1.1.1`) included. Elsewhere a bare number or a
  token with colons is a port, a size or a duration.
- In free text a dotted name counts when its last label is a plausible TLD (a country code, a common or lab TLD, one of
  scope.in's) and no file extension, or when scope.out names it or a domain above it. So does the host of a UNC path
  outside a UNC tool's arguments.
- An argument of a network tool is the word bash makes of it, quotes and escapes resolved (`nc "10.0.0."5 80`, `nmap
  "-i"R 5`). Names compare without case or trailing dot (`magi.addresses.hostname`).
- A network tool is the command bash runs, however it is spelled (`n""c`, `/usr/bin/nc`), behind a wrapper too. In text
  whose reader may be no bash its name counts as written as well (`C:\\Tools\\nc.exe`), in a program's literal with its
  case alone (`"Host header sent"` names no `host`). A name that holds an expansion (`${X}c`) names no tool.
- A tool that reaches a host with none on its line has its row's (`specs.Reach`: `aws s3 ls`), unless the line names
  another (`--endpoint-url`) or a word that stays on this machine (`aws configure list`).
- A reserved name (`.example`, `.invalid`) and one of a reverse zone (`10.in-addr.arpa`, `ip6.arpa`) are never a
  destination. An address of the ranges kept for examples counts: `magi.exec.scope` says whether the engagement holds
  it. On a fuzzer's line a placeholder (`FUZZ.lab.htb`) outside a host position is none.

Command text:
- Chained commands, redirections and quoted runs are read, and so are the texts a command hands to another reader
  (`walk.Line.texts`): a substitution; the line of a shell's `-c`, `eval`, `su -c`, `flock -c`, tmux or watch; ssh's
  remote command and ProxyCommand; rsync's `-e`; what `nxc -x` or `-X` runs on its target; an interpreter's inline
  program; the here-doc or here-string a shell, an interpreter or `at` reads its program from. No quoting of the option,
  the line or the runner's name hides one, nor a command that execs another (`xargs sh -c '…'`, `find -exec`).
- What a sender is handed (`curl -d "x=;nc evilbox 80"`) or finds on its here-doc, and a schedule `crontab` reads from
  one, are each read as a line of their own.
- What a pipe brings a command is not read, nor a text held deeper than the levels read. A shell's words after its
  command string and a program's arguments are data.
- The `#!` line that opens a text is the command line the kernel runs.
- Text a line only holds as data (another command's quoted argument, a comment, a here-doc nothing reads) is not read.
  It is read where a tool's name stands in text nothing parses as commands (a file's content, a display field), in a
  line that defines the command's name, and in a line typed into a session, whose reader may be no bash (`"x=http://h;nc
  evilbox 80"`).
- In program source, addresses and URL hosts count anywhere, a name only inside a string literal and not as program text
  there (`f"{node.name}"`, an import statement). A tool's host counts where a literal starts as a command line (`"cd
  /tmp; nc evilbox 80"`) or opens a list or a call that holds one (`run(["nc", "evilbox", "80"])`). A program's
  `sys.argv[n]` in such a list is traced to its line's arguments; any other computed host is out of reach.
- A source in a language of its own (`readings`) names no host by its own names, but by a name in a string or a comment:
  SQL's chains of at most three parts, a jq filter's names, PowerShell's `$x.Name`.
- A URL whose scheme names no network host (`tables.NON_NETWORK_SCHEMES`: `s3://`, `file://`) names none. Any other
  scheme does in a URL tool's own argument; elsewhere a network scheme does (`tables.NETWORK_SCHEMES`), and the
  authority of an unknown one (`myapp://cb`) is free text. An `xmlns` value in a start tag names none.
- A URL's host holding an `@` is each part between them. One with text glued on is the name it starts with
  (`http://box)`, `'http://h.test'/x`), and the text as written too where a letter or a digit follows
  (`http://web{n}/`). One that starts as no name does (`http://{host}/`) is a placeholder.
- A URL-encoded word is read decoded as well, a name from a URL's path, query or fragment as standing there.
- Not destinations: an email's local part, a `user@` in a path or query, a product version (`Chrome/126.0.0.0`), an
  address in a spoofable identity header (`X-Forwarded-For`) but as a mention, a name with a file extension outside a
  URL's host (a country code's counts as a tool's host: `nc acme.pl 443`), the value of an option that names a file to
  write or a login, and the plain file a redirection writes (`2>err.info`).
- Host variables: a shell variable in a host position is every value the line gave it (`walk.Line.env`), an array all
  its elements, a script's `$1` the arguments of the line that runs it (`files.script_envs`). One that cannot be traced
  names none: an associative array, one `read -a` or `mapfile` fills, a slice, a substitution's output.
- A here-doc a bare `cat` writes to a file, or a shell or an interpreter reads as its program, is taken out of the line
  and checked as that content (`walk.Line.rest`), its substitutions staying command text; any other stays in the line
  whole.

Tiers (`walk.Tier`, ADR-0040), on a line bash runs, in a script, in a program's source and on a typed line; a display
line, a pane line read back and a file's content have contacts alone:
- Contact, where a program takes a destination: a tool's host by its row, `/dev/tcp`, a value traced to either; a URL
  that begins an argument, or an address or a name that is the whole of a host-shaped field of one (`u@h`, `h:port`,
  `--opt=h`); each such piece of a sender's argument or of an assignment's or a loop's values, unless every use of the
  variable is a mention (`files.unreached`: a line bash runs alone); what a mention command prints for another command to
  read; a here-doc's body, a redirection's target, the `#!` line; everything on a line that leaves a quote open. In program source: a URL or an address in a literal, a name that is the whole of a
  literal's field, a bare word outside every literal and comment.
- Mention, refused only when excluded, held back or unread: any other argument with blanks, text inside a field, a
  URL's path or query, the value of an option its tool keeps or sends as text (`arguments.is_text`: a body, a header,
  a cookie, a login, a file it writes), a spoofable header's address; a name the line pins to another address
  (`hosts.pinned`); what a printer, a here-doc or a here-string gives a tool that sends bytes, a command line apart
  (`walk._Prints.said`); in program source, a comment, a docstring, prose
  in a literal, what a literal's address holds past its host and the value of a header (`"Host": "x"`).
- Aside, never refused, a mention in a script: a comment; the operands of a mention command (`echo`, `grep`, `ls`) whose
  output reaches no command but such ones; a `for` list or an assignment only those read (`walk._Prints`).

Files and terminals:
- Only the line's own text is scanned: an encoded payload and a host inside a file are out of its reach.
- `files.run_files` names the pod files a line has a program act on, so that their content is checked before it runs:
  what it executes, a shell or an interpreter runs or a compiler builds, a target list, a configuration, a schedule, a
  word list whose keyword stands in the host asked or that the line does not place, and a file read into a
  substitution or a `while read` loop where it may reach a contact. A path the line does not spell out is "unreadable"
  where a program runs it. The block that describes a file of a tool's own format is not read (`magi.yamlio.undescribed`).
- `files.written_paths` names the files a line writes, as written, `files.copied_sources` those it copies from and
  `files.config_writes` the tool configurations it writes from anything but literal text.
- A path a line runs, copies from or writes a configuration to is named from where the line starts, past its changes of
  directory (`Enters`); a configuration in every way they may go (`combinations`, at most `CHANGES_READ` changes). Of a
  text that leaves a quote open the readers are asked of what bash runs before it fails (`Line.closed`).
- `shell_changes`: a typed line hands its terminal to another shell or program. `remote_shell`: it opens a client's
  shell on another machine.

Modules, from the bottom: `specs` (the tool rows), `tables` (data computed from them), `shell` (the one lexer),
`arguments` (a tool's words read by its row), `trace` (variables), `resolve` (what a command runs), `hosts` (the hosts
of an argument or a URL), `walk` (a text read once), then its readers: `readings`, `roles` (the hosts of tools), `files`,
`assembly` (the destinations), `acts` (what the commands do at a target), `session` and `signals` (the processes a line
kills)."""
from magi.exec.extract.assembly import (
    destination,
    destinations,
    placeholder,
)
from magi.exec.extract.hosts import IPV4
from magi.exec.extract.session import remote_shell, shell_changes
from magi.exec.extract.shell import (
    CHANGES_READ,
    EXPANSION,
    UNSPELLED,
    Enters,
    combinations,
    readable,
    unquote,
    unspelled,
)
from magi.exec.extract.tables import KNOWN_TLDS, NET_TOOLS
from magi.exec.extract.trace import ARGS_LATER, Env
from magi.exec.extract.walk import HereDoc

__all__ = ["ARGS_LATER", "CHANGES_READ", "EXPANSION", "IPV4", "KNOWN_TLDS", "NET_TOOLS", "UNSPELLED", "Enters",
           "Env", "HereDoc", "combinations", "destination", "destinations", "placeholder",
           "readable", "remote_shell", "shell_changes", "unquote", "unspelled"]
