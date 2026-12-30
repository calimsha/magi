"""The secret detector, and the redaction of what MAGI writes and keeps.

The detector (`find_secret`) knows a literal secret by its shape. Redaction masks more: the value of a key such as
`password:` too and, in a command line, that of a flag that takes a password. `redact_secret_text` reads prose,
`redact_command` a command line, and `redact_free_text` a text that may be either.

A redaction run over the output of another, or over a text already cut, can miss a secret: a mark or a cut hides what it
is known by. So `redact_free_text` and `record_spans` read the text as written, and `cut_redacted` cuts last.
`docs/architecture/engagement-directory.md` tells what each rule masks, `docs/security.md` (C3) what is redacted."""
from __future__ import annotations

import re
from bisect import bisect_left, bisect_right
from collections import Counter
from collections.abc import Callable, Iterable, Iterator, Mapping
from math import log2
from typing import Any, Literal, NamedTuple

# ---------------------------------------------------------------- detection

_KEY_HEADER_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
# The keys and tokens a provider issues under a prefix of its own.
_ISSUED_KEYS = (
    r"sk-(?:ant|proj|svcacct|admin|or-v1)-[A-Za-z0-9_-]{20,}",      # Anthropic, OpenAI, OpenRouter
    r"sk-[A-Za-z0-9]{32,}",                                         # OpenAI's older keys, DeepSeek
    r"(?:gsk_|xai-|pplx-)[A-Za-z0-9]{40,}",                         # Groq, xAI, Perplexity
    r"(?:hf_|r8_)[A-Za-z0-9]{30,}",                                 # Hugging Face, Replicate
    r"nvapi-[A-Za-z0-9_-]{40,}",                                    # NVIDIA
    r"AIza[A-Za-z0-9_-]{35}",                                       # Google: an API key
    r"GOCSPX-[A-Za-z0-9_-]{28}",                                    # Google: an OAuth client secret
    r"ya29\.[A-Za-z0-9_-]{20,}",                                    # Google: an access token
    r"gh[a-z]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{40,}",       # GitHub
    r"gl(?:pat|dt|rt|cbt|ptt|ft|soat|imt|agent|oas)-[A-Za-z0-9_-]{20,}",   # GitLab
    r"xox[a-z](?:\.xox[a-z])?-[A-Za-z0-9-]{10,}",                   # Slack
    r"xapp-\d-[A-Za-z0-9-]{10,}",                                   # Slack: an app's token
    r"[rs]k_(?:live|test)_[A-Za-z0-9]{20,}",                        # Stripe
    r"SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}",                  # SendGrid
    r"\d{8,10}:AA[A-Za-z0-9_-]{33}",                                # Telegram: a bot's token
    r"npm_[A-Za-z0-9]{36}|pypi-[A-Za-z0-9_-]{50,}",                 # npm, PyPI
    r"dckr_[a-z]{3}_[A-Za-z0-9_-]{20,}",                            # Docker Hub
    r"hv[sbr]\.[A-Za-z0-9_-]{24,}",                                 # HashiCorp Vault
    r"do[opr]_v1_[0-9a-f]{64}|dapi[0-9a-f]{32}",                    # DigitalOcean, Databricks
    r"shp[a-z]{2}_[0-9a-fA-F]{32}",                                 # Shopify
    r"ATATT3[A-Za-z0-9_=-]{50,}",                                   # Atlassian
    r"gl(?:sa|c)_[A-Za-z0-9_+/=]{30,}",                             # Grafana
)
_SECRET_PATTERNS = [
    ("private-key block", _KEY_HEADER_RE),
    ("AWS access key id", re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")),
    ("provider key", re.compile(rf"(?<![A-Za-z0-9_-])(?:{'|'.join(_ISSUED_KEYS)})")),
    ("JWT", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{6,}")),
]
_TOKEN_RE = re.compile(r"[A-Za-z0-9+/=_-]{20,}")
_HEX_RE = re.compile(r"[0-9a-fA-F]+")
_DIGEST_HEX_LENGTHS = (40, 64, 128)      # git/sha1, sha256, sha512
_DIGEST_WORD_RE = re.compile(r"(?i)(?<![A-Za-z0-9])(?:sha-?(?:1|224|256|384|512)(?:sum)?|md5(?:sum)?|hash(?:es)?|checksums?|digests?|commits?)(?![A-Za-z0-9])")
_UUID_RE = re.compile(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")
_ATOM_RE = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|[0-9]+")     # a word, an acronym or a number
_HASHED_NAME_RE = re.compile(r"(?:[A-Za-z][A-Za-z0-9]*[-_])+[0-9a-fA-F]{8,64}")   # `entry-<hex>` (of `entry-<hex>.js`)
_EXT_RE = re.compile(r"\.[A-Za-z0-9]{1,6}(?![A-Za-z0-9])")
_SLUG_PART_RE = re.compile(r"[A-Za-z]{2,}|[A-Za-z0-9]{1,3}")
_SLUG_WORD_RE = re.compile(r"[A-Za-z]{4,}")
WORDISH_ATOM = 3.0      # mean atom length from which a run is built of words; a random token's atoms run 1-2.5


def _shannon(s: str) -> float:
    if not s:
        return 0.0
    return -sum((n / len(s)) * log2(n / len(s)) for n in Counter(s).values())


def _wordish(run: str) -> bool:
    """Whether `run` is built of words and numbers, as an operation name, a path or `key=word` is. A random token
    switches between letter cases and digits every character or two."""
    atoms = _ATOM_RE.findall(run)
    return bool(atoms) and sum(map(len, atoms)) / len(atoms) >= WORDISH_ATOM


def _slug(run: str) -> bool:
    """Whether `run` is a hyphenated slug, such as `b1-refunds-after-swap-a1`. A random base64url token has long parts
    that mix letters and digits, or too few words."""
    parts = run.split("-")
    return (len(parts) >= 3 and all(_SLUG_PART_RE.fullmatch(p) for p in parts)
            and sum(bool(_SLUG_WORD_RE.fullmatch(p)) for p in parts) >= 2)




def _digest_labelled(text: str, start: int, end: int) -> bool:
    """Whether the line that holds `text[start:end]` names a content digest."""
    first = text.rfind("\n", 0, start) + 1
    last = text.find("\n", end)
    return _DIGEST_WORD_RE.search(text, first, len(text) if last < 0 else last) is not None


def _secret_run(run: str, labelled: Callable[[], bool] = lambda: False, after: str = "") -> str | None:
    """What a run of `_TOKEN_RE` looks like when it is an apparent secret, else None. `labelled` says whether its line
    names a digest; `after` is the text that follows it."""
    if _HEX_RE.fullmatch(run):
        if len(run) == 32:                  # an NT hash has the shape of an MD5 digest, so no label excuses one
            return "32-hex hash"
        if len(run) in _DIGEST_HEX_LENGTHS and not labelled():
            return f"{len(run)}-hex run with no digest label"
        return None
    if _UUID_RE.fullmatch(run):
        return None
    if _HASHED_NAME_RE.fullmatch(run.rsplit("/", 1)[-1]) and _EXT_RE.match(after):
        return None
    if len(run) >= 24 and _shannon(run) >= 3.6 and not _wordish(run) and not _slug(run):
        return "high-entropy token"
    return None


class Secret(NamedTuple):
    """An apparent literal secret of a text: what it looks like, and where it stands."""
    label: str
    start: int
    end: int


def issued_key(text: str) -> Secret | None:
    """A key or token in `text` that is known by a shape of its own, else None. Of several, the order of
    `_SECRET_PATTERNS` decides, not their place."""
    return next((Secret(label, *m.span()) for label, rx in _SECRET_PATTERNS if (m := rx.search(text))), None)


def looks_like_secret(text: str | None) -> str | None:
    """What the apparent literal secret in `text` looks like (`find_secret`), None when it holds none."""
    found = find_secret(text)
    return None if found is None else found.label


def find_secret(text: str | None) -> Secret | None:
    """An apparent literal secret in `text`, else None: one that `issued_key` knows, else the first run that reads as a
    hash or a random token."""
    if not text:
        return None
    if found := issued_key(text):
        return found
    for m in _TOKEN_RE.finditer(text):
        label = _secret_run(m.group(), lambda m=m: _digest_labelled(text, m.start(), m.end()), text[m.end():m.end() + 8])
        if label:
            return Secret(label, *m.span())
    return None


# ---------------------------------------------------------------- redaction

REDACTED_SECRET = "[secret: redacted]"
_REDACTED_ARG = "***"
Span = tuple[int, int]
_REF_SPAN_RE = re.compile(r"\[secret: [^\]\n]*\]")          # a pod reference written in place of a secret
_KEY_BLOCK_RE = re.compile(_KEY_HEADER_RE.pattern + r"(?:.*?-----END [A-Z0-9 ]*PRIVATE KEY-----|.*)", re.DOTALL)
_PATH_RUN_PREFIXES = ("/", "evidence/", "loot/")
# The key of a secret's pair, the quote it closes and its separator. The longer keywords end any identifier
# (`DB_PASSWORD`, `clientSecret`, `X-Auth-Token`), `pwd` and `pass` only as a word of one (`db_pwd`, `userPass`, and
# `SSHPASS`; not `compass`). More words may follow all but `pass` (`tokenUrl`, `secret2`; not the plural `tokens`).
# The pattern opens with the class of a keyword's first letter, so that the search skips to one.
_KEY_RE = re.compile(
    r"(?P<key>[PpSsTtAa\u017f](?:(?:(?i:(?<=p)ass(?:word|wd|phrase)|(?<=s)ecret|(?<=t)oken|(?<=a)pi[_-]?key)"
    r"|(?<![A-Za-z0-9].)(?i:(?<=p)wd)|(?<=[a-z0-9]P)wd)"
    r"(?:(?:[_-]|(?<=[a-z])(?=[A-Z])|(?=[0-9]))[A-Za-z0-9_-]{0,64}+)?"
    r"|(?:(?<![A-Za-z0-9].)|(?<=[a-z0-9]P)|(?i:(?<=ssh.)))(?i:(?<=p)ass)))"
    r"(?P<quote>\\*[\"'])?\s*(?P<sep>[:=])")


def looks_like_secret_key(name: str) -> bool:
    """Whether `name`, a field or key standing alone, names a secret, as `redact_secret_text` reads `name=`."""
    return _KEY_RE.search(name + "=") is not None


_HSPACE_RE = re.compile(r"[ \t]*")
_SPACE_RE = re.compile(r"\s*")
_BARE_RE = re.compile(r"\S*")
_QUOTE_RE = re.compile(r"\\*[\"']")
# a quoted value with its escapes, to its closing quote or, unclosed, to the end of its line
_QUOTED_RE = re.compile(r"""(["'])(?:\\[^\n]|(?!\1)[^\\\n])*(?:\1|\\?(?=\n|\Z))""")


def _after(rx: re.Pattern[str], text: str, at: int, end: int | None = None) -> int:
    """Where the match of `rx` that starts at `at` ends, none of it past `end`; `at` when it does not match."""
    m = rx.match(text, at, len(text) if end is None else end)
    return at if m is None else m.end()


_QUERY_NEXT = re.compile(r"&[A-Za-z0-9_.%\[\]-]+=")                  # the next pair of a query string or a form body
_CLOSERS = frozenset("\\\"'])}>,;.:")                              # what may end a run after the quote that closes a string
_ALREADY_CLOSERS = "])}>,;:'\"`"                                        # what may follow a `***` that is a whole value
_BLOCK_RE = re.compile(r"[|>][+-]?[0-9]?[+-]?[ \t]*(?:#[^\r\n]*)?\r?\n")  # a YAML block scalar's indicator, ending its line
_ITEM_RE = re.compile(r"([ \t]*)-(?:[ \t]+|(?=\r?\n|\Z))")             # an item of a YAML block sequence
_KEY_LINE_RE = re.compile(r"([ \t]*(?:-[ \t]+)*)[\"']?[\w.-]*")     # what stands before a key that opens its line
CREDENTIAL_STATES = frozenset({
    "empty", "expired", "invalid", "malformed", "missing", "nil", "none", "nothing", "null", "required", "revoked",
    "undefined", "unknown", "unset"})
"""The states a credential is reported in, left as written after `token:` and `secret:`. Never a word that somebody sets
as a credential, such as `root`, `admin`, `test`, `default` or `changeme`."""
_STATE_KEYS = ("secret", "token")
# `: expired` or `: line 15` after the key, on its line. Only what ends a sentence or a string may follow before the
# next whitespace: a word that goes on in another way is a value.
_KV_STATE_RE = re.compile(r"[ \t]*:[ \t]+([A-Za-z]+)(?:( [0-9]{1,9})(?=\Z|\s|[,.;)\]](?:\s|\Z))"
                          r"|\.*(?:[&'\",;\]][^\w\s]*)?(?!\S))")
# prose `user / Passw0rd`: the word after `<name> / `
_PAIR_RE = re.compile(r"[\w.\\@-][ \t]+/[ \t]+([^\s,;]+)")
_AUTH_RE = re.compile(r"""(?i)\b(?:proxy-)?authorization(?:\\*["'])?\s*:\s*(?:\\*["'])?"""
                      r"""(?:(?:bearer|basic|token|digest|ntlm|negotiate)\s+)?((?:[^\s'"\\]++|\\++(?!["']))+)""")
_BEARER_RE = re.compile(r"(?i)\bbearer\s+([A-Za-z0-9._~+/=-]+)")
_TOKENISH_RE = re.compile(r"[0-9_~+/=-]|\.\w")        # a credential value, not a word of prose ("Bearer header")
# a URL's password, to the last `@` before its path; one in quotes may hold a `/` or a blank too
_URL_USERINFO_RE = re.compile(r"://[^\s/:@'\"]+:(?!\*\*\*@[^\s/@'\"]*+(?!@))"
                              r"('[^'\n]*+'|\"[^\"\n]*+\"|[^\s/'\"]+)@")
# the account of `user:pass@host` or `dom/user:pass@host` at a word's start: no mail link, no ARN, no `host.name:port/`
_ACCOUNT_RE = re.compile(r"(?:^|(?<=[\s'\"]))(?!(?:mailto|arn):|(?:localhost|[\w-]+(?:\.[\w-]+)+):[0-9]{1,5}/)"
                         r"[\w.$\\-]+(?:/[\w.$-]+)?:")
# The rest of the word after the account, by the quote that opens the word ("" for none): to that quote, or past it when
# `@host` follows (`"user:pass"@host`). Without one, a password in quotes of its own is read the same way.
_ACCOUNT_REST = {
    "'": re.compile(r"[^\s']*+(?:'@[^\s'\"]*+)?"), '"': re.compile(r"[^\s\"]*+(?:\"@[^\s'\"]*+)?"),
    "": re.compile(r"'[^'\n]*+'@[^\s'\"]*+|\"[^\"\n]*+\"@[^\s'\"]*+|'[^\s']*+|\"[^\s\"]*+|[^\s'\"]*+")}
_AT_HOST_RE = re.compile(r"@(?=[\w\[])(?!sha[0-9]+:)")     # an `@` a host follows, not an image's digest


def _merged(spans: Iterable[Span]) -> list[Span]:
    """`spans` in order, those that overlap or touch joined and the empty ones dropped."""
    out: list[Span] = []
    for s, e in sorted(spans):
        if out and s <= out[-1][1]:
            out[-1] = (out[-1][0], max(e, out[-1][1]))
        elif s < e:
            out.append((s, e))
    return out


def _outside(spans: list[Span], held: list[Span]) -> list[Span]:
    """The parts of `spans` outside `held`. Each list must be in order and hold no overlap."""
    out: list[Span] = []
    k = 0
    for s, e in spans:
        while k < len(held) and held[k][1] <= s:
            k += 1
        j = k
        while j < len(held) and held[j][0] < e:
            if s < held[j][0]:
                out.append((s, held[j][0]))
            s, j = max(s, held[j][1]), j + 1
        if s < e:
            out.append((s, e))
    return out


def _holding(spans: list[Span], i: int) -> Span | None:
    """The span of `spans` (in order, no overlap) that holds position `i`."""
    if not spans:
        return None
    k = bisect_right(spans, i, key=lambda span: span[0]) - 1
    return spans[k] if k >= 0 and i < spans[k][1] else None


def _matches(rx: re.Pattern, text: str, refs: list[Span], *, whole: bool = False) -> Iterator[re.Match]:
    """The matches of `rx` that start outside `refs`, those inside another included: the word a pair ends with can name
    the next pair. With `whole` a match is redacted whole, and the search goes on after it."""
    pos = 0
    while (m := rx.search(text, pos)) is not None:
        ref = _holding(refs, m.start())
        if ref is None:
            yield m
        pos = ref[1] if ref is not None else max(m.end(), m.start() + 1) if whole else m.start() + 1


def _run_is_secret(run: str, labelled: Callable[[], bool] = lambda: False, after: str = "") -> bool:
    if run.startswith(_PATH_RUN_PREFIXES):          # a file path is judged per segment, so it stays readable
        segs = run.split("/")
        return any(_secret_run(seg, labelled, after if i == len(segs) - 1 else "") for i, seg in enumerate(segs))
    return _secret_run(run, labelled, after) is not None


def _token_spans(text: str, taken: list[Span]) -> list[Span]:
    """The runs that read as a secret in what `taken` leaves of `text`: the references and what the other rules redact,
    in order. A run ends where one of them starts."""
    found: list[Span] = []
    last, eol, named = 0, -1, False

    def labelled(run: re.Match) -> bool:            # each line is searched once, however many runs it holds
        nonlocal eol, named
        if run.start() > eol:
            named, eol = _digest_labelled(text, *run.span()), _line_end(text, run.end(), [])
        return named
    for s, e in [*taken, (len(text), len(text))]:
        runs = list(_TOKEN_RE.finditer(text, last, s))
        found += (m.span() for m, stop in zip(runs, [*(run.start() for run in runs[1:]), s], strict=False)
                  if _run_is_secret(m.group(), lambda m=m: labelled(m), text[m.end():min(m.end() + 8, stop)]))
        last = e
    return found


def _kv_state(text: str, m: re.Match, refs: list[Span]) -> bool:
    """Whether the word after `_KEY_RE` match `m` reports a credential's state (`token: expired`) or a parser's error
    (`unclosed token: line 1`) and is no value."""
    # only after a bare `token:` or `secret:` that is a word of its own: after another key, a quoted one or `=`, any
    # word is a value
    key, start = m["key"], m.start()
    if m["quote"] or not key.isascii() or key.lower() not in _STATE_KEYS:
        return False
    if start and not text[start - 1].isspace() and ((ref := _holding(refs, start - 1)) is None or ref[1] != start):
        return False
    said = _KV_STATE_RE.match(text, m.end("key"))
    if said is None:
        return False
    value = said[1].lower()
    return value in CREDENTIAL_STATES or (value == "line" and said[2] is not None)


def _line_end(text: str, at: int, blocks: list[Span], stop: int | None = None) -> int:
    """Where the line of position `at` ends in the redacted text, `stop` at the latest. A line break inside one of the
    private-key blocks `blocks` ends no line, since one mark replaces the block."""
    stop = len(text) if stop is None else stop
    while (eol := text.find("\n", at, stop)) >= 0:
        block = _holding(blocks, eol)
        if block is None:
            return eol
        at = block[1]
    return stop


def _lines(text: str, at: int, blocks: list[Span], deeper: int, dash: int | None = None) -> list[Span]:
    """The lines of the YAML block that starts at line start `at`, without their indentation: those indented by more
    than `deeper` characters and, in a sequence whose dashes stand at column `dash`, its items after their dash."""
    spans: list[Span] = []
    while at < len(text):
        eol = _line_end(text, at, blocks)
        end = eol - 1 if eol > at and text[eol - 1] == "\r" else eol
        body = _after(_HSPACE_RE, text, at, end)
        if body < end:
            if body - at == dash and (item := _ITEM_RE.match(text, at, end)) is not None:
                body = item.end()
            elif body - at <= deeper:
                break
            spans.append((body, end))
        at = eol + 1
    return spans


def _closing(text: str, at: int, end: int) -> int:
    """Where the quote that closes a string, with its backslashes, starts in run `text[at:end]`: the first quote of the
    closing punctuation the run ends with, else `end`."""
    tail = end
    while tail > at and text[tail - 1] in _CLOSERS:
        tail -= 1
    quote = min((i for q in "\"'" if (i := text.find(q, tail, end)) >= 0), default=-1)
    if quote < 0:
        return end
    while quote > tail and text[quote - 1] == "\\":
        quote -= 1
    return quote


def _kv_value(text: str, m: re.Match, refs: list[Span], blocks: list[Span], *, command: bool) -> list[Span]:
    """The spans of the value after `_KEY_RE` match `m`, none when no value stands there. `blocks` are the private-key
    blocks of `text`."""
    at = _after(_HSPACE_RE, text, m.end())
    # a YAML block scalar or a block sequence: each of its lines is a value
    block = _BLOCK_RE.match(text, at) if m["sep"] == ":" else None
    if block is not None or (m["sep"] == ":" and text.startswith(("\n", "\r\n"), at)):
        line = text.rfind("\n", 0, m.start()) + 1
        opens = _KEY_LINE_RE.fullmatch(text, line, m.start())
        column = len(opens[1]) if opens is not None else _after(_HSPACE_RE, text, line) - line
        if block is None:
            first = text.rfind("\n", 0, _after(_SPACE_RE, text, at)) + 1
            item = _ITEM_RE.match(text, first)
            if item is not None and len(item[1]) >= column:
                return _lines(text, first, blocks, len(item[1]), len(item[1]))
        # a key header in the indicator's comment would take its line break
        elif (_KEY_HEADER_RE.search(text, at, block.end()) is None
              and (lines := _lines(text, block.end(), blocks, column))):
            return lines
    at = _after(_SPACE_RE, text, at)
    if at == len(text) or _holding(refs, at) is not None:
        return []
    if (quote := _QUOTE_RE.match(text, at)) is not None:
        opener, after = quote.group(), quote.end()
        close = text.find(opener, after)
        again = close >= 0 and _line_end(text, after, blocks, close) == close      # on the same line
        if (after == len(text) or text[after].isspace()) and not again:
            return []                               # the quote closes the key's own string (`grep "password=" file`)
        if len(opener) == 1:
            return [(at, _after(_QUOTED_RE, text, at))]
        while close > after and text[close - 1] == "\\":
            close = text.find(opener, close + 1)
        eol = _line_end(text, after, blocks, None if close < 0 else close)
        return [(at, close + len(opener) if eol == close else eol)]
    # an unquoted value stops before the next pair of a query string (`x&user=y`, not `x&y`), before the quote that
    # closes the string its pair stands in, and before full stops
    k = bisect_left(refs, at, key=lambda ref: ref[0])
    end = min(_after(_BARE_RE, text, at), refs[k][0] if k < len(refs) else len(text))
    pair = _QUERY_NEXT.search(text, at, end)
    end = pair.start() if pair is not None else _closing(text, at, end)
    while end > at and text[end - 1] == ".":
        end -= 1
    value = text[at:end]
    if value.startswith(_REDACTED_ARG) and (command or not value[len(_REDACTED_ARG):].strip(_ALREADY_CLOSERS)):
        return []                                   # `redact_command` redacted it
    return [(at, end)] if value else []


def _pair_value(text: str, m: re.Match) -> Span | None:
    """The span of the word of `_PAIR_RE` match `m` when it is password-shaped, else None: six characters or more, in a
    run that holds a letter and a digit."""
    start, end = m.span(1)
    run = text[start:_after(_BARE_RE, text, start)]
    while end > start and text[end - 1] in ".)":
        end -= 1
    shaped = end - start >= 6 and re.search(r"[A-Za-z]", run) is not None and re.search(r"\d", run) is not None
    return (start, end) if shaped else None


def _text_spans(text: str, mark: str, *, command: bool) -> list[Span]:
    """The spans of `text` that a rule finds, in order and none touching another. Each rule reads `text` as written, and
    a `[secret: …]` reference is left out of every span."""
    refs = [m.span() for m in _REF_SPAN_RE.finditer(text)]
    exempting = not command and mark == REDACTED_SECRET    # in a command line `token: expired` is a pair like any other
    blocks = [m.span() for m in _matches(_KEY_BLOCK_RE, text, refs, whole=True)]
    spans: list[Span] = [*blocks, *(m.span() for _label, rx in _SECRET_PATTERNS
                                    for m in _matches(rx, text, refs, whole=True))]
    pos, value = 0, [(0, 0)]
    while (m := _KEY_RE.search(text, pos)) is not None:
        pos = m.end()
        starts = m.start() == value[0][0] < value[-1][1]   # a key that is the value before it is read
        if value[0][0] < m.start() < value[-1][1] and not text[value[0][0]:m.start()].strip("{[\"'"):
            starts = True                                  # a key the value's own brackets stand before is read
        if value[0][0] <= m.start() < value[-1][1] and not starts:   # no other key inside the value before it
            pos = value[-1][1]
        elif (ref := _holding(refs, m.start())) is not None:
            pos = ref[1]
        elif exempting and not starts and _kv_state(text, m, refs):
            continue
        elif found := _kv_value(text, m, refs, blocks, command=command):
            spans += (value := found)
    if not command:
        spans += (pair for m in _matches(_PAIR_RE, text, refs) if (pair := _pair_value(text, m)) is not None)
    for rx in (_AUTH_RE, _BEARER_RE):
        spans += (m.span(1) for m in _matches(rx, text, refs)
                  if (command or _TOKENISH_RE.search(m[1]))
                  and not (m[1].startswith(_REDACTED_ARG) and (command or m[1] == _REDACTED_ARG)))
    spans += (m.span(1) for m in _matches(_URL_USERINFO_RE, text, refs))
    spans = _outside(_merged(spans), refs)
    return _merged([*spans, *_token_spans(text, sorted([*spans, *refs]))])


def _masked(text: str, spans: Iterable[Span], mark: str) -> str:
    """`text` with each of `spans`, in order and none overlapping, replaced by `mark`."""
    out, last = [], 0
    for s, e in spans:
        out += [text[last:s], mark]
        last = e
    return "".join([*out, text[last:]])


def _redact_text(text: str, mark: str, *, command: bool) -> str:
    """`text` with each span of `_text_spans` replaced by `mark`."""
    return _masked(text, _text_spans(text, mark, command=command), mark)


def secrets_in(text: str) -> list[str]:
    """The parts of `text` that `redact_secret_text` replaces, without the quotes around them."""
    return [part for s, e in _text_spans(text, REDACTED_SECRET, command=False) if (part := text[s:e].strip("\"'"))]


def redact_secret_text(text: str, mark: str = REDACTED_SECRET) -> str:
    """Prose with each secret replaced by `mark`: what the detector flags, and what the text before it gives away, be it
    a key, `admin / `, an authorization header or a URL's user name. A `[secret: …]` reference stays."""
    return _redact_text(text, mark, command=False)


# A word of prose, with the punctuation around it. It must not match a piece of a secret that a space or a line's end
# parted from the rest.
_PROSE_WORD_RE = re.compile(r"[(\[]*[A-Z]{0,2}[a-z]{1,15}(?:[-_'][a-z]{1,15}){0,3}[)\].,:;]*")
_AROUND = 4         # the words a refusal quotes on each side of a secret


def redact_deep(v: Any) -> Any:
    """`v` with every string in it, at every depth (a mapping's values, a list's or tuple's items), passed through
    `redact_secret_text`: a value as it is before anything encodes it."""
    if isinstance(v, str):
        return redact_secret_text(v)
    if isinstance(v, Mapping):
        return {k: redact_deep(x) for k, x in v.items()}
    return [redact_deep(x) for x in v] if isinstance(v, list | tuple) else v


def shown_word(word: str) -> str:
    """`word` when it is a word of prose that reads as no secret, else `…`."""
    return word if _PROSE_WORD_RE.fullmatch(word) and looks_like_secret(word) is None else "…"


def secret_place(text: str | None, read: str | None = None) -> str | None:
    """How a refusal says where `text` holds a secret, None when it holds none: its shape, its place and the prose
    beside it. `read` is `text` as the detector is to read it, at the same length."""
    found = find_secret(text if read is None else read)
    if text is None or found is None:
        return None
    # The answer holds no character of the secret, of the word it stands in, of what `redact_secret_text` replaces, or
    # of what follows the name of a password or a token on the line.
    label, start, end = found
    hidden, last = [], 0
    for s, e in _merged([(start, end), *_text_spans(text, REDACTED_SECRET, command=False)]):
        hidden += [text[last:s], "0" * (e - s)]
        last = e
    masked = "".join([*hidden, text[last:]])
    first, stop = masked.rfind("\n", 0, start) + 1, masked.find("\n", end)
    words = list(re.finditer(r"\S+", masked[first:None if stop < 0 else stop]))
    named = next((m.end() for m in words if looks_like_secret_key(text[first + m.start():first + m.end()].rstrip(".,;)]"))), len(masked))
    said = [(m, shown_word(m[0]) if m.end() <= named else "…") for m in words]
    before = [word for m, word in said if first + m.end() <= start][-_AROUND:]
    after = [word for m, word in said if first + m.start() >= end][:_AROUND]
    return (f"{label}, {end - start} characters at line {text.count('\n', 0, start) + 1}, character {start - text.rfind('\n', 0, start)}"
            + "".join(f', {side} "{" ".join(near)}"' for side, near in (("after", before), ("before", after)) if {*near} - {"…"}))


_SH_TOKEN_RE = re.compile(r"""(?:'[^']*'?|"(?:\\.|[^"\\])*"?|\\.|[^\s'"\\;&|()<>])+|[;&|()\n]+""")
_SH_SEP_RE = re.compile(r"[;&|()\n]+")
_CMD_WRAPPERS = frozenset({"sudo", "env", "time", "timeout", "nohup", "exec", "stdbuf", "proxychains", "proxychains4"})
# commands whose -p is a flag or takes a path/pid, never a password
_P_NOT_PASSWORD = frozenset({"mkdir", "cp", "mv", "ls", "tar", "rsync", "install", "read", "ps", "pgrep", "pkill",
                             "perl", "xxd", "netstat", "ss", "lsof", "git", "patch", "wget"})
_PASSWORD_FLAGS = frozenset({"--password", "--pass", "--passwd"})
# A command's own short flags whose value is a password; of other commands -w is a word, a width or a wait. Each needs
# its value, so the argument after it is that value even when it begins with `-` (`ldapsearch -w -xQ7v`). After -p and
# _PASSWORD_FLAGS, which may stand alone, such an argument is an option (`mysql -p -h db`).
_LDAP_CLIENTS = ("ldapsearch", "ldapmodify", "ldapadd", "ldapdelete", "ldapmodrdn", "ldapwhoami", "ldapcompare",
                 "ldapexop")
_COMMAND_PASSWORD_FLAGS: dict[str, frozenset[str]] = {**dict.fromkeys(_LDAP_CLIENTS, frozenset({"-w"})),
                                                      "ldappasswd": frozenset({"-w", "-a", "-s"})}
_USER_FLAGS = frozenset({"-u", "-U", "--user", "--username"})
_PORTSPEC_RE = re.compile(r"[TU:\d,-]*")


def _unquoted(tok: str) -> tuple[int, int]:
    """The start and end of a shell token's content, inside the quotes around it if there are any."""
    if len(tok) >= 2 and tok[0] in "'\"" and tok[-1] == tok[0]:
        return 1, len(tok) - 1
    return 0, len(tok)


def _password_value(tok: str, word: str, *, flag: str) -> bool:
    """Whether `tok`, the value of `flag` in a call of `word`, is a literal password: no `$reference` and, for -p, no
    port, path or URL."""
    s, e = _unquoted(tok)
    v = tok[s:e]
    if not v or v.startswith("$"):
        return False
    if flag == "-p":
        return (word not in _P_NOT_PASSWORD and not _PORTSPEC_RE.fullmatch(v) and "://" not in v
                and not v.startswith(("/", "./", "../", "~")))
    return True


def cut_redacted(text: str, cap: int, redact: Callable[[str], str] = redact_secret_text) -> str:
    """The first `cap` characters of `text` once `redact` has read it whole. Cutting first would leave the prefix of a
    secret that straddles the cap, which the detector no longer recognises."""
    return redact(text)[:cap]


def redact_command(cmd: str) -> str:
    """A command line with each credential replaced by `***`: a password flag's value, the password after an account
    (`-u user:pass`, `user:pass@host`), and what prose masks by a key, a header, a URL or its shape."""
    redacted = _masked(cmd, _flag_spans(cmd), _REDACTED_ARG)
    redacted = _masked(redacted, _account_spans(redacted), _REDACTED_ARG)
    return _redact_text(redacted, _REDACTED_ARG, command=True)


def _account_spans(cmd: str) -> list[Span]:
    """The password of each `user:pass@host` and `dom/user:pass@host` of `cmd`, in order, up to the last `@host` of its
    word. A URL ends the word, since its own password is `_URL_USERINFO_RE`'s to find."""
    spans: list[Span] = []
    pos = 0
    while (m := _ACCOUNT_RE.search(cmd, pos)) is not None:
        start = m.end()
        opener = cmd[m.start() - 1] if m.start() and cmd[m.start() - 1] in "'\"" else ""
        pos = _after(_ACCOUNT_REST[opener], cmd, start)
        if (url := cmd.find("://", start - 1, pos)) >= 0:
            pos = url
        end = max((at.start() for at in _AT_HOST_RE.finditer(cmd, start, pos)), default=start)
        if opener and cmd[end - 1] == opener:
            end -= 1
        elif not opener and cmd[start:start + 1] in ("'", '"') and cmd[end - 1] != cmd[start]:
            start += 1
        if start < end and cmd[start:end] != _REDACTED_ARG:
            spans.append((start, end))
    return spans


def _flag_spans(cmd: str) -> list[Span]:
    """The credentials that the flags of command line `cmd` carry, in order: a password flag's value, and the password
    half of a user flag's."""
    spans: list[Span] = []
    word: str | None = None
    pending: str | None = None
    for m in _SH_TOKEN_RE.finditer(cmd):
        tok, at = m.group(), m.start()
        if _SH_SEP_RE.fullmatch(tok):
            word, pending = None, None
            continue
        is_flag = tok.startswith("-") and len(tok) > 1
        if pending and (not is_flag or pending in _COMMAND_PASSWORD_FLAGS.get(word or "", frozenset())):
            flag, pending = pending, None
            s, e = _unquoted(tok)
            if flag in _USER_FLAGS:
                v = tok[s:e]
                cut = next((i for i, ch in enumerate(v) if ch in ":%"), -1)
                if cut >= 0 and "://" not in v and cut + 1 < len(v) and not v[cut + 1:].startswith("$"):
                    spans.append((at + s + cut + 1, at + e))
            elif _password_value(tok, word or "", flag=flag):
                spans.append((at + s, at + e))
            continue
        pending = None
        if word is None:
            s, e = _unquoted(tok)
            base = tok[s:e].rsplit("/", 1)[-1]
            if base in _CMD_WRAPPERS or tok.isdigit() or (re.match(r"[A-Za-z_][A-Za-z0-9_]*=", tok) is not None):
                continue
            word = base
            continue
        own = _COMMAND_PASSWORD_FLAGS.get(word, frozenset())
        if tok == "-p" or tok in _PASSWORD_FLAGS or tok in _USER_FLAGS or tok in own:
            pending = tok
        elif (tok[:2] == "-p" or tok[:2] in own) and _password_value(tok[2:], word, flag=tok[:2]):
            spans.append((at + 2, at + len(tok)))
    return spans


def _command_spans(cmd: str) -> list[Span]:
    """The spans that `redact_command`'s rules find when each reads `cmd` as written, in no order and overlapping."""
    return [*_flag_spans(cmd), *_account_spans(cmd), *_text_spans(cmd, _REDACTED_ARG, command=True)]


def redact_free_text(text: str) -> str:
    """Text that may hold a command line, with what either redaction finds replaced by REDACTED_SECRET. One run over the
    other's output would miss some: once `x` of `password: x / y` is a mark, `y` no longer reads as a password."""
    spans = [*_command_spans(text), *_text_spans(text, REDACTED_SECRET, command=False)]
    return _masked(text, _merged(spans), REDACTED_SECRET)


def redact_tool_input(value: Any, redact: Callable[[str], str] = redact_command) -> Any:
    """A tool call's input with `redact` applied to every string in it, but for the keys of a dict."""
    if isinstance(value, str):
        return redact(value)
    if isinstance(value, dict):
        return {k: redact_tool_input(v, redact) for k, v in value.items()}
    if isinstance(value, list | tuple):
        return [redact_tool_input(v, redact) for v in value]
    return value


# ---------------------------------------------------------------- a log record: the redaction and the provided values

Rule = Literal["command", "prose"]
MarkedSpan = tuple[int, int, str]       # (start, end, the mark that replaces it)


def record_spans(text: str, values: Iterable[str], rule: Rule | None) -> list[MarkedSpan]:
    """What a record of a log masks in `text`, in order and none touching another: the literal `values` and what `rule`
    finds. Spans that overlap or touch are one, under the rule's mark when the rule found a part of it."""
    # Both are found in `text` as written: a value that reads as a key (`password`) must not hide the secret after it,
    # and a secret that begins with a value must leave no suffix.
    found: list[MarkedSpan] = [(s, s + len(v), _REDACTED_ARG) for v in {x for x in values if len(x) >= MIN_LITERAL_SECRET}
                               for s in _occurrences(text, v)]
    if rule == "command":
        found += ((s, e, _REDACTED_ARG) for s, e in _command_spans(text))
    elif rule == "prose":
        found += ((s, e, REDACTED_SECRET) for s, e in _text_spans(text, REDACTED_SECRET, command=False))
    ruled = REDACTED_SECRET if rule == "prose" else _REDACTED_ARG
    out: list[MarkedSpan] = []
    for s, e, mark in sorted(found):
        if s >= e:
            continue
        if out and s <= out[-1][1]:
            ps, pe, pmark = out[-1]
            out[-1] = (ps, max(pe, e), ruled if ruled in (mark, pmark) else pmark)
        else:
            out.append((s, e, mark))
    return out


def _occurrences(text: str, value: str) -> Iterator[int]:
    """Where `value`, which is not empty, starts in `text`, overlapping occurrences included."""
    at = text.find(value)
    while at >= 0:
        yield at
        at = text.find(value, at + 1)


def masked(text: str, spans: Iterable[MarkedSpan], start: int = 0, end: int | None = None) -> str:
    """`text[start:end]` with each of `spans`, or the part of one, that falls in it replaced by its mark."""
    end = len(text) if end is None else end
    out, last = [], start
    for s, e, mark in spans:
        if e <= start or s >= end:
            continue
        out += [text[last:max(s, start)], mark]
        last = min(e, end)
    return "".join([*out, text[last:end]])


MIN_LITERAL_SECRET = 6             # a shorter value is not redacted as a literal: it would match ordinary text
ORDINARY_WORDS = frozenset({
    "administrator", "backup", "database", "default", "manager", "master", "monitor", "network", "operator", "passwd",
    "password", "private", "public", "secret", "security", "server", "service", "support", "system", "username",
    "welcome"})
"""Words that also serve as passwords, but that a client's text uses anyway, so a promotion does not search a longer
text for one. A redaction masks them all the same. Never a product's name, `changeme` or `Password1`."""


def is_name(secret: str, username: str | None) -> bool:
    """Whether `secret` is its own `username`, in any case: a name, which a text may show."""
    return secret.lower() == (username or "").lower()


def redact_literals(text: str, marks: Mapping[str, str]) -> str:
    """`text` with each key of `marks` replaced by its mark, the longest first, so that a value inside a longer one does
    not leave the rest of that one behind."""
    for v in sorted((v for v in marks if v), key=len, reverse=True):
        text = text.replace(v, marks[v])
    return text


def redact_values(text: str, values: Iterable[str], mark: str = _REDACTED_ARG) -> str:
    """`redact_literals` with one `mark`, for the values that are not too short. Where the text is also read for
    secrets, `record_spans` masks both."""
    return redact_literals(text, {x: mark for x in values if len(x) >= MIN_LITERAL_SECRET})
