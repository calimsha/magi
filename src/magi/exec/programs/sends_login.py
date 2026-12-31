"""Which nuclei templates send a login: `python3 -I sends_login.py <templates directory>` prints the path of each, one a
line, and of each this reading cannot tell of. It reads what a template sends (its requests, variables and payloads), never
what it looks for in a reply, and takes for a login a password's field or variable, an authorization, a token or key the
target did not give, and a form sent to a sign-in, a registration or a reset, or an account named in its address. It ends in
error, with no scan to follow, when the directory cannot be read or holds no template.

`<templates directory> <picked> <elsewhere> <page>,<page>…` also reads which pages the templates listed in the file `picked`,
by their path under the directory, ask an endpoint for, and writes to `elsewhere` the path of each that sends no login and
asks for another page than those given and those that `SHARED` of the listed templates ask for.

`ships <templates directory> <known> <may> <groups> <services> <most> <untried>` says which products ship a default login: a
JSON line for each endpoint of the file `groups` (a line a group: `http` or `tcp`, the names its endpoints are called by, the
file that lists them) called by the name of a product whose template nuclei listed in `known`, with those of its products
whose login may be tried, by the templates listed in `may`, how many logins these send it and how many of one account name a
service of it is sent (`dealt`). The file `services` holds a line for each endpoint: where it is, as its services joined by commas
and, after an `=`, the logins of one account name that a place of them takes at most where that is less; then each account name
that no login may be of there.
`tries <templates directory> <may> <groups> <services> <most> <each> <untried> <copies>` copies the templates to try to the directory
`copies` and prints a line a scan: its protocol, the directory of its templates, `named` where they send a name of their own,
else `plain`, the file of its endpoints and the file that holds a JSON line for each of them, with the products it is tried
for. Both write to `untried` each template of a product of the groups that is left out, and why, and beside it to `withheld.tsv`
each login left out of an account no login may be of (`reserved`, the endpoint, the name).

`check <templates directory> <id>` reads the one template of that id for the tool `run_check` and prints a JSON object
(`checked`): its text, what it sends, what it judges by and why no check may send it. The harness judges a scout's request by
the same reading (`Check`, `exec/requests.py`). A login is judged as above, and a protocol, a key or a value this reading does not hold is a reason not to run it."""
import base64
import json
import os
import re
import sys
from collections import Counter, defaultdict
from itertools import product
from typing import cast
from urllib.parse import unquote


class Unjudged(Exception):
    """What of a template this reading cannot tell."""


KEY = re.compile(r"""(?:"([^"\\]*)"|'([^']*)'|((?:[^\s"'\[\]{}#&*!|>%@`,?-]|[?-](?=\S))(?:(?! #).)*?)) *:(?=\s|$)""")
DASH = re.compile(r"-(?=\s|$)")
QUOTED = re.compile(r""" *(?:"([^"\\]*(?:\\.[^"\\]*)*)"|'([^']*(?:''[^']*)*)')[ \t]*(?:#[^\n]*)?(?:\n|$)""", re.DOTALL)
ESCAPE = re.compile(r"\\(?:x([0-9A-Fa-f]{2})|u([0-9A-Fa-f]{4})|U([0-9A-Fa-f]{8})|(\n)[ \t]*|(.))"
                    r"|[ \t]*\n[ \t]*((?:\n[ \t]*)*)", re.DOTALL)
NAMED = dict(zip('0abtnvfre "/\\N_LP', '\0\a\b\t\n\v\f\r\x1b "/\\\x85\xa0\u2028\u2029'))
HEAD = re.compile(r"([|>])(?:([1-9])?([+-])?|([+-])([1-9]))[ \t]*(?:#.*)?")
FOLD = re.compile(r"^([^ \t\n].*)\n(\n*)(?=[^ \t\n])", re.MULTILINE)


class Yaml:
    """The YAML a template is written in, every value as text: maps and lists by their indent, literal, folded, plain and
    quoted text. Anything else is `Unjudged`. A key or a dash once read becomes spaces, so what follows it on its line
    stands at an indent of its own."""

    def __init__(self, text):
        self.lines, self.at = text.split("\n"), 0

    def indent(self):
        """Where the next line that holds something starts; -1 at the end."""
        while self.at < len(self.lines):
            line = self.lines[self.at]
            held = line.lstrip(" ")
            if held.strip() and held[0] != "#":
                return len(line) - len(held)
            self.at += 1
        return -1

    def value(self, parent):
        """What stands deeper than `parent`; an empty text when nothing does."""
        n = self.indent()
        if n <= parent:
            return ""
        if DASH.match(self.lines[self.at], n):
            return self.list(n)
        if KEY.match(self.lines[self.at], n):
            return self.map(n)
        return self.text(parent)

    def list(self, n):
        out = []
        while self.indent() == n and DASH.match(self.lines[self.at], n):
            line = self.lines[self.at]
            self.lines[self.at] = line[:n] + " " + line[n + 1:]
            out.append(self.value(n))
        return out

    def map(self, n):
        out = {}
        while self.indent() == n and (key := KEY.match(self.lines[self.at], n)):
            name = next(x for x in key.groups() if x is not None)
            if name in out:
                raise Unjudged("a key given twice")
            self.lines[self.at] = " " * key.end() + self.lines[self.at][key.end():]
            if n == 0 and name == "info":       # what the template says of itself, none of it sent
                while self.at < len(self.lines) and self.lines[self.at][:1] in ("", " ", "\t", "#", "-"):
                    self.at += 1
                out[name] = ""
            elif self.indent() == n and DASH.match(self.lines[self.at], n):
                out[name] = self.list(n)
            else:
                out[name] = self.value(n)
        if self.indent() > n:
            raise Unjudged("a line at an indent of its own")
        return out

    def text(self, parent):
        """The text that starts on this line; its further lines stand deeper than `parent`."""
        line = self.lines[self.at].strip()
        self.at += 1
        if line[0] in "|>":
            return self.literal(line, parent)
        if line[0] in "\"'":
            quoted = QUOTED.match(line) or QUOTED.match("\n".join([line, *self.lines[self.at:]]))
            if quoted is None:
                raise Unjudged("a quoted text that does not end")
            self.at += quoted[0][:-1].count("\n")
            if quoted[1] is not None:
                return ESCAPE.sub(unescaped, quoted[1])
            return re.sub(r"[ \t]*\n[ \t]*((?:\n[ \t]*)*)", lambda m: "\n" * m[1].count("\n") or " ",
                          quoted[2]).replace("''", "'")
        if line[0] in "[{&*!%@`":
            raise Unjudged("YAML this reading does not take: " + line[:20])
        out = re.split(r"\s#", line)[0].rstrip()
        read = self.at
        while self.indent() > parent:
            out += "\n" * (self.at - read) or " "
            out += re.split(r"\s#", self.lines[self.at])[0].strip()
            self.at += 1
            read = self.at
        if re.search(r":(?:\s|$)", out):
            raise Unjudged("a map where a text stands")
        return out

    def literal(self, head, parent):
        said = HEAD.fullmatch(head)
        if said is None:
            raise Unjudged("YAML this reading does not take: " + head[:20])
        kind, chomp = said[1], said[3] or said[4]
        if said[2] or said[5]:
            n = max(parent, 0) + int(said[2] or said[5])
        else:
            first = next((x for x in self.lines[self.at:] if x.strip(" ")), "")
            n = len(first) - len(first.lstrip(" "))
        body = []
        while n > parent and self.at < len(self.lines) and not self.lines[self.at][:n].strip(" "):
            body.append(self.lines[self.at][n:])
            self.at += 1
        text = "".join(line + "\n" for line in body)
        if kind == ">":
            text = FOLD.sub(lambda m: m[1] + (m[2] or " "), text)
        if chomp != "+":
            text = text.rstrip("\n") + ("\n" if not chomp and text.strip("\n") else "")
        return text


def unescaped(m):
    code = m[1] or m[2] or m[3]
    if code:
        return chr(int(code, 16))
    if m[5]:
        if m[5] not in NAMED:
            raise Unjudged("an escape YAML does not have")
        return NAMED[m[5]]
    return "" if m[4] else "\n" * m[6].count("\n") or " "


# What a name says: of a field, a header, a cookie, a variable or a payload. A password's is of a login once it is filled, a
# token's by its value
PASSWORD = re.compile(r"(?<!by)(?<!com)(?<!sur)(?<!tres)pass(?!ive|ed|eng|age|ing|port|thr|at)|pwd|psw|(?<!sto)pword|pw(?![a-z])"
                      r"|usernametoken|senha|contrase|kennwort|(?<![a-z])(?:pin|mdp|clave)(?![a-z])", re.IGNORECASE)
# a variable's name ends as a password's does; one that goes on (`passwd_payload`) names something else
PASSWORD_VARIABLE = re.compile(f"(?:{PASSWORD.pattern})(?:words?|wd|phrase|code)?[_-]?\\d*$", re.IGNORECASE)
TOKEN = re.compile(r"(?:token|secret|jwt|credentials?|sess(?:ion)?(?:[_-]?id)?|auth(?:[_-]?cookie)?|access[_-]key"
                   r"|(?:api|auth|app|secret|private|master|handshake)[_-]?key)[\d\]]*$", re.IGNORECASE)
# the token of a page's own form, against requests forged from another, and a .NET library's name
FORGERY = re.compile(r"csrf|xsrf|nonce|captcha|form|atlassian-token|publickeytoken", re.IGNORECASE)
PERSON = re.compile(r"user(?!redirect|-agent)|usr|login|mail|account|^(?:log|uid|uname|name)$", re.IGNORECASE)
ACTION = re.compile(r"\w*(?:action|method|op)|(?:method|operation)name|operation|mode|request|cmd|command|do|act|func|function"
                    r"|task|type", re.IGNORECASE)
ASKED = re.compile(r"samlrequest|relaystate", re.IGNORECASE)        # what asks for a sign-in and holds none
# an address, or an action, that signs in, registers or resets, and no question about it
SIGNING = re.compile(r"(?:(?:log|sign)(?:in|on|up)|(?:log|sign)[_-](?:in|on|up)(?![a-z]))"
                     r"(?!g|fo|s\b|[/_-]?(?:state|status|info|page|settings|logs|banner))"
                     r"|regist(?:er(?!ed)|ration)|authenticat|(?<![a-z])auth(?![a-z])|security_check"
                     r"|(?:forgot|lost|reset|recover|change)(?:[_-]?\w{0,8}[_-])?(?:pass|pwd|account)"
                     r"|(?<!etc/)(?:password|passwd|pwd)(?:[_-]?(?:forgot|lost|reset|recover|change)|(?:\.\w+)?(?:$|\?))"
                     r"|(?:create|add|new)[_-]?(?:user|account)(?![a-z])|(?:user|account)s?[_/-]?(?:create|add|new|save)(?![a-z])",
                     re.IGNORECASE)
# in a packet or a script: an account (the `admin` of MongoDB is a database, NTLM's first message names none), a login's command
ACCOUNT = re.compile(r"(?<![a-z])(?:root|(?<!\$db.{5})(?<!\$db.)admin(?!\.\$cmd)|administrator|default|guest|anonymous|postgres|sa|user|username"
                     r"|login|autologin|ntlmssp(?!\0?\x01))(?![a-z])", re.IGNORECASE | re.DOTALL)
COMMAND = re.compile(r"^\s*(?:\w+ )?(?:user|pass|auth|login)\b", re.IGNORECASE | re.MULTILINE)
SCRIPT = re.compile(r"user|pass|login|auth|cred|\b(?:root|admin|guest|anonymous|postgres|sa)\b", re.IGNORECASE)

# a field, then its value: of a query, a form, a header or JSON; of XML; of a multipart body. A value can hold fields of its own
VALUE = r"""((?:\{\{.*?\}\}|[^\s&;"'<>,\\{}])*)"""
FIELDS = [re.compile(shape + "(?=" + VALUE + ")") for shape in (
    r"""(?<![\w.$\[\]<-])(?<!</)([\w.$\[\]-]{1,64})\\*["']?[ \t]*[=:][ \t]*\\*["']?""",
    r"<(?:[\w.-]+:)?([\w.-]+)(?:\s[^<>]*)?>",
    r"""\bname=\\*["']?([\w.$\[\]-]+)\\*["']?[^\n]*\n(?:[^\n]+\n)*\n""")]
CDATA = re.compile(r"<!\[CDATA\[(.*?)\]\]>", re.DOTALL)
AUTHORIZATION = re.compile(r"""authorization\\*["']?[ \t]*[=:][ \t]*\\*["']?"""
                           r"""(?:(basic|digest|negotiate|ntlm)\b|bearer\b|[\w-]+(?=[ ]+\S))?[ ]*""" + VALUE, re.IGNORECASE)
USERINFO = re.compile(r"""://[^/\s:@?#"'<>]+:[^/\s@?#"'<>]+@""")
JWT = re.compile(r"(?<!\w)eyJ[\w-]{8,}\.[\w-]+")
DIGEST = re.compile(r"(?<!\w)(?!(\w)\1{7})(?=\d*[a-f])[0-9a-f]{32,128}(?!\w)")
SWITCH = re.compile(r"[01]?|true|false|null|none|undefined|on|off|yes|no", re.IGNORECASE)
INJECTED = re.compile(r"\.\./|[^\w.~+/=%-]")

ADDRESS = re.compile(r"^[A-Z]+ +(.*?)(?: +HTTP/.*)?$", re.MULTILINE)
PAGE = re.compile(r"[^/?]*(?:\?.*)?$")       # of an address, its last name and its query
QUERY = re.compile(r"[?&]([^=&]+)=([^&]*)")
EXPRESSION = re.compile(r"\{\{(.*?)\}\}", re.DOTALL)
QUOTE = re.compile(r""""(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'""", re.DOTALL)
NAME = re.compile(r"[A-Za-z_][\w-]*(?![\w(-])")
SIGNED = re.compile(r"\b(?:hmac|md5|sha\d+|generate_jwt|aes\w*)\(")
BASE64 = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")
HEX = re.compile(r"(?:[0-9A-Fa-f]{2}){8,}")

SHARED = 2          # the templates of a scan that ask for a page before the scan asks an endpoint for it
OWN = re.compile(r"(?:\{\{(?:BaseURL|RootURL)\}\})?(/[^{#]*|\?[^{#]*|)(?:#.*)?", re.DOTALL)     # an address of the endpoint's own, as sent

# of a template a check may send: what it holds beside its requests, what a block of them holds, how `flow` orders the blocks
CHECKED = {"id", "info", "http", "requests", "variables", "constants", "flow"}
BLOCK = {"id", "name", "method", "path", "raw", "headers", "body", "payloads", "attack", "threads", "matchers", "matchers-condition",
         "extractors", "redirects", "host-redirects", "max-redirects", "max-size", "stop-at-first-match", "iterate-all", "read-all",
         "req-condition", "cookie-reuse", "disable-cookie", "disable-path-automerge", "skip-variables-check", "unsafe"}
FLOW = re.compile(r"(?:http\(\s*\d*(?:\s*,\s*\d+)*\s*\)|&&|\|\||[()!;\s])*")
FETCHES = {"GET", "HEAD", "OPTIONS"}
WRITES = {"PUT", "PATCH", "DELETE", "MERGE"}        # asked for within a body: of a batch, by the name of a method
BATCHED = re.compile(r"^([A-Z]+) \S+(?: HTTP/[\d.]+)?[ \t]*$", re.MULTILINE)
UPLOAD = re.compile(r"\bfilename\*?[ \t]*=", re.IGNORECASE)
OVERRIDE = re.compile(r"x-http-method(?:-override)?|x-method-override|_method", re.IGNORECASE)
MUTATION = re.compile(r"\bmutation\b(?:\\[nrt]|[\s\w@])*[({]", re.IGNORECASE)
NOTES = re.compile(r"\A(?:@[^\n]*\n)*")           # what a raw request says to nuclei before its first line
# a field of a form or of JSON whose whole value is one expression
FIELD = re.compile(r"""(?<![\w.$\[\]-])([\w.$\[\]-]{1,64})(?:=|\\*"[ \t]*:[ \t]*\\*"?)(\{\{[^{}]*\}\})(?=\\*"|[&\s,}\]]|$)""")
AGENT = re.compile(r"^user-agent[ \t]*:", re.IGNORECASE | re.MULTILINE)
# what nuclei gives a request by itself
BUILT_IN = re.compile(r"BaseURL|RootURL|Hostname|Host|Port|Path|File|Scheme|FQDN|RDN|DN|TLD|SD|randstr(?:_\w+)?|interactsh-url")
TAGS = re.compile(r"^ +tags:[ \t]*[\"']?([\w.,: -]+?)[\"']?[ \t]*(?:#.*)?$", re.MULTILINE)

# the default logins. Of a template's path: the directory it lies in, a vendor's or the product's own, and the product
PRODUCT = re.compile(r"(?:.*/)?([^/]+)/([^/]+)-default(?:[-.].*)?\.yaml")
PROTOCOLS = {"http": "http", "requests": "http", "tcp": "tcp", "network": "tcp"}      # those a default login is tried by
# what a block holds whose logins can be counted, an address of the endpoint's own, and a raw request sent to another host
COUNTED = (BLOCK - {"iterate-all"}) | {"digest-username", "digest-password", "inputs", "host", "port", "read-size"}
AT_ENDPOINT = re.compile(r"(?:[/?{].*)?", re.DOTALL)
ELSEWHERE = re.compile(r"\{\{(?:(?:Host|Hostname|Port|Scheme|FQDN|RDN|DN|TLD|SD)\}\}|(?:BaseURL|RootURL)\}\}(?![/?{]|$))")
SENT_ELSEWHERE = re.compile(r"\s*(?:@.*\n)*@Host:", re.IGNORECASE)
# what a login says of its account: a user before a password in an address, a command that names one, a command that gives a password
USER = re.compile(r"""://([^/\s:@?#"'<>]+):[^/\s@?#"'<>]+@""")
NAMING = re.compile(r"(?:\w+ )?(?:user|login)\s+(\S+)", re.IGNORECASE)
GIVING = re.compile(r"(?:\w+ )?(?:pass|auth)\b", re.IGNORECASE)
PIECE = re.compile(f"{QUOTE.pattern}|{NAME.pattern}", re.DOTALL)
OWN_NAME = re.compile(rb"^[ \t]*[\"']?User-Agent[\"']?[ \t]*:", re.IGNORECASE | re.MULTILINE)

SILENT = {"id", "info", "flow", "self-contained", "workflows", "dns", "ssl", "whois", "file"}   # send nothing, or a name alone
READ = {"raw", "path", "headers", "body", "inputs", "address", "steps", "payloads"}             # each by its protocol's reading


def template(path, text):
    """The template `text` of the file `path`; None when the file holds none."""
    if path.lower().endswith(".json"):
        try:
            doc = json.loads(text)
        except ValueError:
            return None
    else:
        doc = Yaml(text).value(-1)
    return doc if isinstance(doc, dict) and "info" in doc else None


def listed(x):
    return x if isinstance(x, list) else [x] if x else []


def named(x, name=""):
    """Each text in `x` with the key it stands under; what looks through a reply is left out."""
    if isinstance(x, dict):
        for key, held in x.items():
            if key not in ("matchers", "extractors"):
                yield from named(held, key)
    elif isinstance(x, list):
        for held in x:
            yield from named(held, name)
    elif x:
        yield name, str(x)


def names(text):
    """What the expressions of `text` take a value from."""
    return {name for held in EXPRESSION.findall(text) for name in NAME.findall(QUOTE.sub('""', held))}


def fields(text):
    text = CDATA.sub(r"\1", text)
    return [field for shape in FIELDS for field in shape.findall(text)]


def requests(block):
    """The requests of an HTTP block, each its head and its body. Nuclei adds the headers and the body of the block to a raw
    one too."""
    headers = "".join("\n%s: %s" % header for header in (block.get("headers") or {}).items())
    body = block.get("body") or ""
    for raw in listed(block.get("raw")):
        head, *rest = re.split(r"\n[ \t]*\n", raw.replace("\r\n", "\n").lstrip(), maxsplit=1)
        yield re.sub(r"\A(?:@[^\n]*\n)+", "", head).rstrip("\n") + headers, "\n".join([*rest, body])
    for path in listed(block.get("path")):
        yield (block.get("method") or "GET") + " " + path + headers, body


class Judge:
    """What of a login one template sends, in words; an `Unjudged` where this reading cannot tell."""

    def __init__(self, doc):
        self.blocks = [(kind, block) for kind, held in doc.items() if kind not in SILENT for block in listed(held)]
        self.extracted = {each["name"] for _, block in self.blocks for each in listed(block.get("extractors")) if "name" in each}
        self.given = {}         # the variables and payloads, each with its values
        for held in (doc.get("variables"), doc.get("constants"), *(block.get("payloads") for _, block in self.blocks)):
            for name, value in (held or {}).items():
                self.given.setdefault(name, []).extend(text for _, text in named(value))

    def signs(self):
        for kind, block in self.blocks:
            if kind in ("variables", "constants"):
                continue
            if kind in ("http", "requests"):
                yield from self.http(block)
            elif kind in ("tcp", "network", "websocket"):
                yield from self.socket(block)
            elif kind == "headless":
                yield from self.browser(block)
            elif kind == "javascript":
                yield from self.script(block)
            else:
                yield Unjudged("a protocol this reading does not take: " + kind)
            for name, text in named({key: held for key, held in block.items() if key not in READ}):
                yield from self.sent(f"{name}: {text}")

    def http(self, block):
        for head, body in requests(block):
            yield from self.request(head, body)

    def request(self, head, body):
        yield from self.sent(head + "\n\n" + body)
        line = ADDRESS.search(unquote(head))
        address = line[1] if line else ""
        page = cast("re.Match[str]", PAGE.search(address))[0]
        if SIGNING.search(page) and any(PERSON.search(name) and any(map(ACCOUNT.fullmatch, self.meant(value)))
                                        for name, value in QUERY.findall(page)):
            yield "an account named in the address of a sign-in, a registration or a reset"
        held = [field for text in self.meant(body) for field in fields(unquote(text))]
        filled = any(value and not ACTION.fullmatch(name) and not ASKED.fullmatch(name) for name, value in held)
        if SIGNING.search(address) or any(ACTION.fullmatch(name) and SIGNING.search(value) for name, value in held):
            if filled:
                yield "a form sent to a sign-in, a registration or a reset"
            elif not held and re.search(r"[\w+/=]{16}|\{\{", body):
                yield Unjudged("a body it cannot read, sent to a sign-in, a registration or a reset")
        elif filled and names(address) & self.extracted and not re.search(r"\w", EXPRESSION.sub("", address)):
            yield Unjudged("a form sent to an address the target gives")

    def socket(self, block):
        yield from self.sent("\n".join("%s: %s" % header for header in (block.get("headers") or {}).items()))
        for each in [{"data": block.get("address")}, *listed(block.get("inputs"))]:
            data = each.get("data") or ""
            for text in self.meant(bytes.fromhex(data).decode("latin-1") if each.get("type") == "hex" else data):
                yield from self.packet(text)

    def packet(self, data):
        data = HEX.sub(lambda run: bytes.fromhex(run[0]).decode("latin-1"), data)
        if re.search(r"[^\s\x20-\x7e]", data):
            if found := ACCOUNT.search(data + "\n" + data.replace("\0", "")):       # in ASCII or in UTF-16
                yield Unjudged("a packet that names an account: " + found[0])
        else:
            for line in map(str.strip, data.splitlines()):
                if COMMAND.search(line) or ACCOUNT.fullmatch(line):
                    yield "a login's command: " + line
            yield from self.sent(data)

    def browser(self, block):
        for step in listed(block.get("steps")):
            args = step.get("args") or {}
            if step.get("action") in ("text", "keyboard", "select", "files"):
                yield "a form filled in a browser"
            elif step.get("action") == "script":
                yield from self.script(args)
            else:
                yield from self.sent("%s: %s\n%s" % (args.get("key"), args.get("value"), args.get("url")))

    def script(self, block):
        for _, text in named(block):
            if found := SCRIPT.search(text):
                yield Unjudged("a script that names a login: " + found[0])
            yield from self.packet(text)

    def meant(self, text):
        """`text`, then the values of each variable and payload it takes, as deep as they take each other."""
        texts, taken = [text], set()
        for each in texts:
            for name in names(each) & self.given.keys() - taken:
                taken.add(name)
                texts += self.given[name]
        return texts

    def sent(self, text):
        """The signs in a text of any protocol: a password's field or variable, an authorization, a token."""
        for meant in self.meant(text):
            text = unquote(meant)
            for run in BASE64.findall(text):
                try:
                    text += "\n" + base64.b64decode(run, validate=True).decode()
                except ValueError:      # no base64, or of no text
                    pass
            held = fields(text)
            person = any(value and PERSON.search(name) for name, value in held)
            for name, value in held:
                if PASSWORD.search(name):
                    if value or person:
                        yield "a password's field: " + name
                elif TOKEN.search(name) and not FORGERY.search(name):
                    yield from self.token(name, value)
            for scheme, value in AUTHORIZATION.findall(text):
                if scheme and value:
                    yield "an authorization: " + scheme
                else:
                    yield from self.token("authorization", value)
            if USERINFO.search(text):
                yield "a user and a password in an address"
            if JWT.search(text):
                yield "a token: JWT"
            if found := DIGEST.search(EXPRESSION.sub(" ", text)):
                yield Unjudged("a token or a digest: " + found[0])
            for name in names(text):
                yield from self.variable(name)
            for held in EXPRESSION.findall(text):
                if found := SIGNED.search(held):
                    yield Unjudged("a value signed or hashed for the target: " + found[0] + ")")

    def variable(self, name):
        if PASSWORD_VARIABLE.search(name):
            yield "a password's variable: " + name
        elif name in self.given:
            if TOKEN.search(name) and not FORGERY.search(name):
                yield "a token's variable: " + name
        elif name not in self.extracted and (PERSON.search(name) or TOKEN.search(name)):
            yield Unjudged("a value the template does not give: " + name)

    def token(self, name, value):
        """A token the template writes: not an empty one, a switch, an injected text or what the target's replies gave."""
        written, taken = EXPRESSION.sub("", value), names(value)
        if SWITCH.fullmatch(value) or INJECTED.search(written):
            return
        if written or not taken or taken & self.given.keys():
            yield "a token: " + name
        elif not taken <= self.extracted:
            yield Unjudged("a token the template does not give: " + name)


def pages(doc):
    """The pages the HTTP requests of a template ask the endpoint for, each its path and query; None for one at another
    port or host, or that is known as the template runs alone."""
    for block in listed(doc.get("http")) + listed(doc.get("requests")):
        lines = [ADDRESS.search(raw.replace("\r\n", "\n").lstrip()) for raw in listed(block.get("raw"))]
        for address in [line[1] if line else "{{" for line in lines] + listed(block.get("path")):
            own = OWN.fullmatch(address)
            yield own and (own[1] if own[1].startswith("/") else "/" + own[1])


class Check(Judge):
    """One template read for a check: what it asks for (`asks`), each request whole as it is written (`sends`), the
    variables its caller gives (`needs`), whether it sends a browser's name of its own (`agent`) and whether it sends a body
    (`body`), each once `never` was read to its end."""

    def __init__(self, doc):
        super().__init__(doc)
        self.doc, self.asks, self.sends, self.needs = doc, [], [], set()
        self.agent = self.body = False

    def never(self):
        """Why no check sends it."""
        for key in sorted(self.doc.keys() - CHECKED):
            if key == "self-contained":
                if self.doc[key] != "false":
                    yield "it asks an address of its own and none of the hosts it is given"
            else:
                yield "it holds `%s`, and a check is HTTP requests alone, with no program and no other protocol" % key
        if not FLOW.fullmatch(self.doc.get("flow") or ""):
            yield "it runs JavaScript of its own (`flow`)"
        for sign in self.signs():
            yield "whether it signs in cannot be told: %s" % sign if isinstance(sign, Unjudged) else "it sends " + sign
        for kind, block in self.blocks:
            if kind in ("http", "requests"):
                yield from self.requests(block)
        if not self.asks:
            yield "it sends no HTTP request"

    def requests(self, block):
        for key in sorted(block.keys() - BLOCK):
            yield "its requests use `%s`, which no check is sent with" % key
        for name, values in (block.get("payloads") or {}).items():
            if not isinstance(values, list):
                yield "the values of `%s` are in a file beside it, which is not read" % name
        if block.get("unsafe", "false") != "false" and {block.get(key, "false") for key in ("redirects", "host-redirects")} != {"false"}:
            yield "it follows a redirect that nuclei cannot be told to leave (`unsafe`)"
        notes = [cast("re.Match[str]", NOTES.match(raw.replace("\r\n", "\n").lstrip()))[0] for raw in listed(block.get("raw"))]
        for note, (head, body) in zip(notes + [""] * len(listed(block.get("path"))), requests(block)):
            self.sends.append(note + head + ("\n\n" + body.strip("\n") if body.strip() else ""))
            line, _, headers = head.partition("\n")
            method, _, address = line.partition(" ")
            yield from self.asked(block, method, address, headers, body)

    def asked(self, block, method, address, headers, body):
        address = re.sub(r" +HTTP/[\d.]+\s*$", "", address).strip()
        self.asks.append(method + " " + address)
        self.agent = self.agent or bool(AGENT.search(headers))
        self.body = self.body or method == "POST" or bool(body.strip())
        head = address + "\n" + headers
        meant = self.meant(head + "\n\n" + body)
        said = [unquote(text.replace("+", " ")) for text in meant]
        if method not in FETCHES | {"POST"}:
            yield "it sends " + (method or "a request with no method")
        for name, value in (field for text in said for field in fields(text)):
            if OVERRIDE.fullmatch(name) and value.upper() not in FETCHES | {method} or name.lower() == "method" and value.upper() in WRITES:
                yield "it asks for another method than the one it is sent by: " + value
        for verb in sorted(WRITES & {*BATCHED.findall("\n".join(self.meant(body)))}):
            yield "it sends %s in a batch" % verb
        if any(map(UPLOAD.search, self.meant(headers + "\n" + body))):
            yield "it uploads a file"
        if any(map(MUTATION.search, said)):
            yield "it sends a GraphQL mutation"
        if any("interactsh" in text for text in meant):
            yield "it needs an address outside the target that answers for it"
        if any("\n" in text for text in self.meant(head)[1:]):
            yield "a value of its own breaks a line of its request"
        if block.get("skip-variables-check") != "true":
            yield from self.asks_its_caller(address, headers, body)

    def asks_its_caller(self, address, headers, body):
        """A variable the caller gives stands alone, as the value of a field of the address's query, of a form or of JSON that
        names no operation and holds no query."""
        def beside(m):
            alone = EXPRESSION.fullmatch(m[2])
            return "" if alone and alone[1] in self.unknown(m[2]) and not ACTION.fullmatch(m[1]) and m[1].lower() != "query" else m[0]
        self.needs |= self.unknown(address, headers, body)
        for name in sorted(self.unknown(QUERY.sub(beside, address), headers, FIELD.sub(beside, body))):
            yield "its caller would give `%s`, which stands where an address, a query or an operation's name does" % name

    def unknown(self, *texts):
        """The variables of `texts` that neither the template, an answer it read nor nuclei gives."""
        return {name for text in texts for meant in self.meant(text) for name in names(meant)
                if name not in self.given and name not in self.extracted and not BUILT_IN.fullmatch(name)}

    def rule(self):
        """What the template judges its answers by, and how it orders and repeats its requests, a line each."""
        said = ["flow: " + self.doc["flow"]] if self.doc.get("flow") else []
        for n, (_, block) in enumerate(((kind, block) for kind, block in self.blocks if kind in ("http", "requests")), 1):
            how = {key: held for key, held in block.items() if key not in READ | {"id", "name", "method", "matchers", "extractors"}}
            said += ["block %d, %s: %s" % (n, key, worded(held)) for key, held in how.items()]
            for key in ("matchers", "extractors"):
                said += ["block %d, %s: %s" % (n, key[:-1], worded(each)) for each in listed(block.get(key))]
        return said


def placed(judge, block):
    """The requests of an HTTP block; `Unjudged` for one to another port or host than the endpoint's."""
    if any(map(SENT_ELSEWHERE.match, listed(block.get("raw")))):
        raise Unjudged("a request to another host")
    for head, body in requests(block):
        line = ADDRESS.search(head)
        address = line[1] if line else "{{Host}}"
        first = EXPRESSION.match(address)
        given = judge.given.get(first[1].strip()) if first else None
        for at in [held + address[first.end():] for held in given] if first and given else [address]:
            if not AT_ENDPOINT.fullmatch(at) or ELSEWHERE.match(at):
                raise Unjudged("a request to an address of its own")
        yield head, body


def logins(doc):
    """The logins template `doc` sends an endpoint, each as the accounts it names (`accounts`): each request that signs in, or
    each connection that does, for each row its block's payloads make; the scan follows no redirect. `Unjudged` where that
    cannot be told."""
    judge, flow, sent = Judge(doc), doc.get("flow") or "", []
    order = re.findall(r"\d+|\(\s*\)", flow)            # the blocks it names, each at most once: `http()` is every one
    if (doc.get("self-contained", "false") != "false" or not FLOW.fullmatch(flow) or len(set(order)) < len(order)
            or len(order) > 1 and not all(map(str.isdigit, order))):
        raise Unjudged("where it sends its requests, or how often")
    given = {**(doc.get("variables") or {}), **(doc.get("constants") or {})}
    for kind, block in judge.blocks:
        if kind in ("variables", "constants"):
            continue
        if kind not in PROTOCOLS:
            raise Unjudged("a protocol of no scan: " + kind)
        if odd := sorted(block.keys() - COUNTED):
            raise Unjudged("`%s`" % odd[0])
        taken = rows(block)
        if PROTOCOLS[kind] == "http":
            each = any(True for name, text in named({key: held for key, held in block.items() if key not in READ})
                       for _ in judge.sent("%s: %s" % (name, text)))
            digest = "\ndigest-username: " + (block.get("digest-username") or "")
            for head, body in placed(judge, block):
                if each or any(True for _ in judge.request(head, body)):
                    sent += [accounts(spoken(head + digest + "\n\n" + body, {**given, **row}), row) for row in taken]
        elif any(True for _ in judge.socket({"inputs": listed(block.get("inputs"))})):
            lines = "\n".join(each.get("data") or "" for each in listed(block.get("inputs")))
            sent += [{name} for _ in listed(block.get("host")) for row in taken for name in signed(spoken(lines, {**given, **row}))]
    if not sent:
        raise Unjudged("no login it sends is seen")
    return sent


def rows(block):
    """What the payloads of a block give each time it is sent: a value of each name, or of one name where no `attack` pairs
    them."""
    lists, how = block.get("payloads") or {}, block.get("attack")
    if not all(isinstance(held, list) for held in lists.values()):
        raise Unjudged("payloads in a file")
    if how in ("pitchfork", "clusterbomb"):
        return [dict(zip(lists, held)) for held in (zip if how == "pitchfork" else product)(*lists.values())]
    return [{name: value} for name, held in lists.items() for value in held] or [{}]


def spoken(text, given, taking=()):
    """`text` with each expression as the texts and the values of `given` it is made of, joined, whatever function it hands them
    to; the name of any other value stays."""
    def value(name):
        return spoken(given[name], given, (*taking, name)) if name in given and name not in taking else "{{%s}}" % name
    return EXPRESSION.sub(lambda m: "".join(x[1:-1] if x[0] in "\"'" else value(x) for x in PIECE.findall(m[1])), text)


def accounts(text, row):
    """The accounts a request that signs in may be of, in lower case: each its authorization, its address or a field names, else
    what the payloads call one; "" alone where nothing does, so the logins with no name count together."""
    text, found = unquote(text), []
    for scheme, value in AUTHORIZATION.findall(text):
        if scheme.lower() == "basic":
            try:
                value = value if ":" in value else base64.b64decode(value).decode()
            except ValueError:      # no base64, or of no text
                pass
            found.append(value.partition(":")[0])
    found += USER.findall(text)
    found += [value for name, value in fields(text) if value and PERSON.search(name) and not ACTION.fullmatch(name)]
    return {name.lower() for name in found or [value for name, value in row.items() if PERSON.search(name)] or [""]}


def signed(text):
    """The account of each login the lines sent over one connection make, in lower case: each a line names, and once more for
    each password past its first; "" for one no line names."""
    out, given = [], True           # whether the last account named was given a password, or none was named
    for line in map(str.strip, text.splitlines()):
        if said := NAMING.match(line) or ACCOUNT.fullmatch(line):
            out.append(said[said.re.groups].lower())
            given = False
        elif GIVING.match(line):
            if given:
                out.append(out[-1] if out else "")
            given = True
    return out or [""]


def worded(held):
    """A value of a template on one line."""
    if isinstance(held, dict):
        return "; ".join("%s: %s" % (key, worded(each)) for key, each in held.items())
    return ", ".join(map(worded, held)) if isinstance(held, list) else held


def labels(text):
    """The tags of the template `text`."""
    info = re.search(r"^info:.*\n(?:[ \t#-].*\n|\n)*", text, re.MULTILINE)
    tags = TAGS.findall(info[0]) if info else []
    if len(tags) != 1:
        raise Unjudged("its tags")
    return [tag.strip().lower() for tag in tags[0].split(",") if tag.strip()]


def held_by(root, name):
    """Each template under `root` whose id is `name`, its path there and its text."""
    called = re.compile(r"^id:[ \t]*[\"']?%s[\"']?[ \t]*(?:#.*)?$" % re.escape(name), re.MULTILINE)
    held = []
    for folder, _, files in os.walk(root, onerror=refuse):
        for file in files:
            if file.lower().endswith(".yaml"):
                path = os.path.join(folder, file)
                with open(path, "rb") as f:
                    text = f.read().decode("utf-8", "replace")
                if called.search(text.lstrip("\ufeff").replace("\r\n", "\n")):
                    held.append((os.path.relpath(path, root), text))
    return held


def checked(root, name):
    """What a check by the template whose id is `name` is: its `file` under `root` and its `text`, `root` and None where no
    template has the id; its `id` and its `tags`; what it `asks` for and `sends`, its `rule` and the values it gives by itself
    (`given`); the variables it `needs`; whether it sends a name of its own (`agent`) or a `body`; and why no check sends it (`never`), one it cannot read
    among them."""
    said = {"id": name, "file": root, "text": None, "tags": [], "asks": [], "sends": [], "rule": [], "given": {},
            "needs": [], "agent": False, "body": False, "never": []}
    held = held_by(root, name)
    if not held:
        return said
    said["file"], said["text"] = held[0]
    if len(held) > 1:
        return {**said, "never": ["more than one template has its id"]}
    try:
        text = said["text"].lstrip("\ufeff").replace("\r\n", "\n")
        read = Yaml(text)
        doc = read.value(-1)
        if "\ufffd" in text or read.indent() != -1 or not isinstance(doc, dict) or doc.get("id") != name:
            raise Unjudged("a part of its text")
        tags = labels(text)
        check = Check(doc)
        never = list(dict.fromkeys(check.never()))
    except Exception as e:      # noqa: BLE001 - a template this reading trips on is one it cannot tell of
        return {**said, "never": ["it cannot be read: %s" % e]}
    return {**said, "tags": tags, "asks": check.asks, "sends": check.sends, "rule": check.rule(), "given": check.given,
            "needs": sorted(check.needs), "agent": check.agent, "body": check.body, "never": never}


def listing(path):
    """The templates of a listing of nuclei's, by their path under the templates directory."""
    with open(path, encoding="utf-8") as f:
        return [line for line in f.read().splitlines() if line.endswith(".yaml")]


def products(path):
    """The names of the product a default-login template is for: its path's, alone and after its directory's. The template's
    tags name its vendor and its kind of device beside it."""
    said = PRODUCT.fullmatch(path.lower())
    return {said[2], said[1] + "-" + said[2]} if said else set()


def default_logins(root, may):
    """Of the default-login templates listed in `may`: those whose logins can be counted, by path, each its protocol, the names
    it goes by, its logins (`logins`) and its text; and of each other, by its path, the names it goes by and why. A web template
    goes by its product (`products`), one of a connection by its tags, which name the protocol whatever serves it."""
    held, left, paths, read = {}, {}, sorted(listing(may)), 0
    for path in paths:
        called = products(path)
        try:
            with open(os.path.join(root, path), "rb") as f:
                data = f.read()
            read += 1
            text = data.decode("utf-8-sig", "replace").replace("\r\n", "\n")
            doc = template(path, text) or {}
            kinds = {PROTOCOLS[kind] for kind in doc.keys() & PROTOCOLS.keys()}
            if len(kinds) != 1:
                raise Unjudged("the protocol")
            (kind,) = kinds
            if kind == "tcp":
                called = set(labels(text))
            held[path] = kind, called, logins(doc), data
        except Exception as e:      # noqa: BLE001 - a template this reading trips on is one it cannot tell of
            left[path] = called, "its logins cannot be counted: %s" % e
    if paths and not read:
        sys.exit("no default-login template under " + root)
    return held, left


def lines_of(path):
    with open(path, encoding="utf-8") as f:
        return f.read().splitlines()


def dealt(held, left, groups, services, most, each, untried):
    """Each endpoint of `groups` in order: its protocol, the names it is called by and the templates of `held` to try there, by
    path; last how many logins of one account name a service of it is sent. That is `most` or fewer (`inf`: no bound), or what
    `services` gives the place, whatever endpoints the service is listed as, and an endpoint is sent `each` logins or fewer: a
    template that would send more, or a login of a name that none may be of there, is left out there. Writes to `untried` each
    template so left out, and those of `left` that go by a name of the endpoints, with why."""
    at, bound, nobody, withheld = {}, {}, {}, {}
    for endpoint, places, *kept in (line.split("\t") for line in lines_of(services)):
        given = [place.partition("=") for place in places.split(",")]
        at[endpoint], nobody[endpoint] = [place for place, _, _ in given], set(kept)
        bound.update((place, float(n or most)) for place, _, n in given)
    asked = sorted((endpoint, kind, names.split(",")) for kind, names, file in (line.split("\t") for line in lines_of(groups))
                   for endpoint in lines_of(file))
    met = {name for _, _, names in asked for name in names}
    why = {path: said for path, (called, said) in left.items() if not called.isdisjoint(met)}
    sent, out = defaultdict(Counter), []
    for endpoint, kind, names in asked:
        trying = []
        for path, (of, called, tries, _) in held.items():
            if of != kind or called.isdisjoint(names):
                continue
            more = Counter(name for login in tries for name in login)
            if kept := sorted(more.keys() & nobody[endpoint]):
                why.setdefault(path, "a login of %s at %s, which no login may be of" % (", ".join(kept), endpoint))
                withheld.update(((endpoint, name), None) for name in kept)
                continue
            over, n, name = max((sent[place][name] + k - bound[place], sent[place][name] + k, name)
                                for place in at[endpoint] for name, k in more.items())
            every = len(tries) + sum(len(held[one][2]) for one in trying)
            if over > 0 or every > each:
                why.setdefault(path, "%d logins of %s at %s" % ((n, name or "no account name", endpoint) if over > 0 else
                                                                (every, "every account name", endpoint)))
                continue
            trying.append(path)
            for place in at[endpoint]:
                sent[place].update(more)
        out.append((endpoint, kind, names, trying))
    with open(untried, "w", encoding="utf-8") as f:
        f.writelines("%s (%s)\n" % (os.path.basename(path), said) for path, said in sorted(why.items()))
    with open(os.path.join(os.path.dirname(untried), "withheld.tsv"), "w", encoding="utf-8") as f:
        f.writelines("reserved\t%s\t%s\n" % one for one in withheld)
    return [(*one, max((n for place in at[one[0]] for n in sent[place].values()), default=0)) for one in out]


def line(said):
    return json.dumps(said, separators=(",", ":")) + "\n"


def ships(root, known, may, groups, services, most, untried):
    every, may_run = {path: products(path) for path in listing(known)}, set(listing(may))
    shipped = set().union(*every.values())
    if not shipped:
        sys.exit("nuclei lists no default-login template")
    held, left = default_logins(root, may)
    left.update((path, (called, "a tag no scan runs")) for path, called in every.items() if path not in may_run)
    for endpoint, _, names, paths, of_account in dealt(held, left, groups, services, float(most), float("inf"), untried):
        trying = [name for name in names if any(name in held[path][1] for path in paths)]
        if said := [name for name in names if name in shipped or name in trying]:
            sys.stdout.write(line({"default-logins": said, "to-try": trying, "logins": sum(len(held[path][2]) for path in paths),
                                   "of-account": of_account, "endpoint": endpoint}))


def tried(root, may, groups, services, most, each, untried, copies):
    held, left = default_logins(root, may)
    scans = defaultdict(list)
    for endpoint, kind, names, paths, _ in dealt(held, left, groups, services, float(most), float(each), untried):
        if paths:
            asked = [name for name in names if any(name in held[path][1] for path in paths)]
            scans[kind, tuple(paths)].append((endpoint, line({"default-logins": asked, "tried": asked, "endpoint": endpoint})))
    os.makedirs(copies)
    for n, ((kind, paths), endpoints) in enumerate(scans.items()):
        beside = os.path.join(copies, str(n))
        for end, lines in ((".txt", [endpoint + "\n" for endpoint, _ in endpoints]), (".json", [said for _, said in endpoints])):
            with open(beside + end, "w", encoding="utf-8") as f:
                f.writelines(lines)
        owns = set()
        for path in paths:
            data = held[path][3]
            own = "named" if kind == "http" and OWN_NAME.search(data) else "plain"
            owns.add(own)
            to = os.path.join(beside, own, path)
            os.makedirs(os.path.dirname(to), exist_ok=True)
            with open(to, "wb") as f:
                f.write(data)
        for own in sorted(owns):
            print(kind, os.path.join(beside, own), own, beside + ".txt", beside + ".json", sep="\t")


def main(root, picked=None, elsewhere=None, known=""):
    asked = {}
    if picked:
        with open(picked, encoding="utf-8") as f:
            asked = {os.path.join(root, line): set() for line in f.read().splitlines()}
    paths = sorted(os.path.join(folder, file) for folder, _, files in os.walk(root, onerror=refuse) for file in files
                   if file.lower().endswith((".yaml", ".json")))
    found, sent = 0, set()
    for path in paths:
        with open(path, encoding="utf-8-sig", errors="replace") as f:
            text = f.read()
        try:
            doc = template(path, text)
            named = doc is not None and any(Judge(doc).signs())
        except Exception:       # noqa: BLE001 - a template this reading trips on is one it cannot tell of
            doc, named = {}, True
        found += doc is not None
        if doc and path in asked:
            asked[path].update(pages(doc))
        if named:
            print(path)
            sent.add(path)
    if not found:
        sys.exit("no nuclei template under " + root)
    if elsewhere:
        times = Counter(page for held in asked.values() for page in held if page)
        taken = {*known.split(","), *(page for page, n in times.items() if n >= SHARED)}
        with open(elsewhere, "w", encoding="utf-8") as f:
            f.writelines(path + "\n" for path, held in asked.items() if path not in sent and not held <= taken)


def refuse(error):
    raise error


if __name__ == "__main__":
    try:
        if sys.argv[1:2] == ["check"]:
            print(json.dumps(checked(*sys.argv[2:])))
        elif sys.argv[1:2] == ["ships"]:
            ships(*sys.argv[2:])
        elif sys.argv[1:2] == ["tries"]:
            tried(*sys.argv[2:])
        else:
            main(*sys.argv[1:])
    except OSError as e:
        sys.exit("the templates cannot be read: %s" % e)
