"""Redaction: what each redactor of `magi.redaction` replaces and leaves as written, and the command-line
secrets on secret-gated engagements: the transcript index and coordinator.log carry the command with only the
credential values replaced; non-gated types record what was run."""
import asyncio
import random
import re

import pytest
from fixtures.coordinator import lab
from fixtures.coordlog import log_records, log_texts

from magi.coordinator.telemetry import Telemetry
from magi.mcp.worker import make_exec
from magi.redaction import (
    REDACTED_SECRET,
    cut_redacted,
    looks_like_secret,
    redact_command,
    redact_free_text,
    redact_secret_text,
    redact_tool_input,
    redact_values,
    secret_place,
)
from magi.runtime.base import SessionEvent
from magi.state import EventStore

# Secrets are built at run time so no literal credential sits in the source.
_PW, _BEARER, _MYSQL = "S3cr3t" + "!", "abc.def" + ".ghi", "Hun" + "ter2"
_WORD, _SAME = "open" + "sesame", "Zeta" + "9Z"
CASES = [
    (f"sshpass -p '{_PW}' ssh u@h", "sshpass -p '***' ssh u@h"),
    (f"curl -s -H 'Authorization: Bearer {_BEARER}' https://api.acme.example/v1/me",
     "curl -s -H 'Authorization: Bearer ***' https://api.acme.example/v1/me"),
    (f"mysql -u root -p{_MYSQL} -h 10.0.0.5 app", "mysql -u root -p*** -h 10.0.0.5 app"),
]


@pytest.mark.parametrize(("cmd", "want"), [
    *CASES,
    (f"hydra -l contractor -p '{_PW}' ssh://10.0.0.5", "hydra -l contractor -p '***' ssh://10.0.0.5"),
    (f"nxc smb 10.0.0.5 -u jdoe --password {_MYSQL}", "nxc smb 10.0.0.5 -u jdoe --password ***"),
    (f"curl -u admin:{_MYSQL} http://10.0.0.5/", "curl -u admin:*** http://10.0.0.5/"),
    (f"smbclient -U 'CORP\\jdoe%{_MYSQL}' //10.0.0.5/c$", "smbclient -U 'CORP\\jdoe%***' //10.0.0.5/c$"),
    (f"impacket-psexec corp/admin:{_MYSQL}@10.0.0.5", "impacket-psexec corp/admin:***@10.0.0.5"),
    (f"curl -d 'user=a&password={_MYSQL}' http://h/login", "curl -d 'user=a&password=***' http://h/login"),
    (f"SSHPASS='{_PW}' sshpass -e ssh u@h", "SSHPASS=*** sshpass -e ssh u@h"),
    ("evil-winrm -i 10.0.0.5 -u administrator -H " + "8846f7eaee8fb117" + "ad06bdd830b7586c",
     "evil-winrm -i 10.0.0.5 -u administrator -H ***"),
    (f'sshpass -p "{_PW}" ssh u@h', 'sshpass -p "***" ssh u@h'),
    # a value with a space, an escaped space, an escaped quote; an account at the start of the line
    ('sshpass -p "two words" ssh u@h', 'sshpass -p "***" ssh u@h'),
    ("sshpass -p two\\ words ssh u@h", "sshpass -p *** ssh u@h"),
    ('sshpass -p "a \\" b" ssh u@h', 'sshpass -p "***" ssh u@h'),
    (f"admin:{_MYSQL}@10.0.0.5", "admin:***@10.0.0.5"),
    # first and last character alike, a quote that never closes, a lone quote: all part of the value
    (f"sshpass -p {_SAME} ssh u@h", "sshpass -p *** ssh u@h"),
    (f"sshpass -p '{_PW}", "sshpass -p ***"), ("sshpass --password '", "sshpass --password ***"),
    ("mysql -u root -pX app", "mysql -u root -p*** app"),
    (f"curl --user admin:{_MYSQL} http://10.0.0.5/", "curl --user admin:*** http://10.0.0.5/"),
    (f"smbclient --username 'CORP\\jdoe%{_MYSQL}' //10.0.0.5/c$",
     "smbclient --username 'CORP\\jdoe%***' //10.0.0.5/c$"),
    (f"nxc smb 10.0.0.5 -u jdoe --pass {_MYSQL}", "nxc smb 10.0.0.5 -u jdoe --pass ***"),
    (f"nxc smb 10.0.0.5 -u jdoe --passwd {_MYSQL}", "nxc smb 10.0.0.5 -u jdoe --passwd ***"),
    (f"curl -u a:{_MYSQL} http://10.0.0.5/", "curl -u a:*** http://10.0.0.5/"),
    ("curl -u jdoe:x http://10.0.0.5/", "curl -u jdoe:*** http://10.0.0.5/"),
    ("curl -u :8080 http://10.0.0.5/", "curl -u :*** http://10.0.0.5/"),
    ("smbclient -U '%hunter2' //10.0.0.5/c$", "smbclient -U '%***' //10.0.0.5/c$"),
    (f"git clone https://jdoe:{_MYSQL}@github.com/acme/repo.git",
     "git clone https://jdoe:***@github.com/acme/repo.git"),
    (f'curl -H "Authorization: Bearer {_WORD}" https://api.acme.example/',
     'curl -H "Authorization: Bearer ***" https://api.acme.example/'),
    # a separator starts a new command, a flag is not the value of -u, a lone - is a value and not a flag
    (f"ls -p . && sshpass -p {_PW} ssh u@h", "ls -p . && sshpass -p *** ssh u@h"),
    (f"/usr/bin/sshpass -p {_PW} ssh u@h", "/usr/bin/sshpass -p *** ssh u@h"),
    (f"tool -u -p {_PW} host", "tool -u -p *** host"), ("tool --password -", "tool --password ***"),
    # nothing secret: left exactly as written
    ("nmap -p 22,80,443 -sV 10.0.0.5", None), ("nmap -p- -T4 10.0.0.5", None), ("ssh -p 2222 u@h", None),
    ("mkdir -p loot/smb && cd loot", None), ("hydra -l a -P /usr/share/wordlists/rockyou.txt ssh://h", None),
    ("sqlmap -u 'http://h:8080/item?id=1' --batch", None), ("echo $PASS | sudo -S id", None),
    # an empty value, a $reference, a user with no password, a value with no user part before the :
    ("sshpass -p '' ssh u@h", None), ('curl --password "" http://h/', None),
    ('sshpass -p "$SSHPASS" ssh u@h', None), ("sshpass -p $PW ssh u@h", None),
    ("mysql -u root -p$DBPASS app", None),
    ("curl -u admin: http://10.0.0.5/", None), ("smbclient -U 'jdoe%' //10.0.0.5/c$", None),
    ("curl -u admin:$PASS http://10.0.0.5/", None), ("smbclient -U 'jdoe%$PASS' //10.0.0.5/c$", None),
    ("tool -u : host", None), ("tool -u host:", None),
    # a path, an env assignment or a timeout before a command whose -p takes no password; the command word
    # is never a flag; a flag after -p means -p took no value; `user / word` is prose, which a command keeps
    ("echo ok | tar -pxf a.tar", None), ("/usr/bin/tar -pxf backup.tar", None),
    ("LC_ALL=C tar -pxf backup.tar", None), ("timeout 10 tar -pxf backup.tar", None),
    ("-ptool ssh u@h", None),
    ("tool -p -v 10.0.0.5", None), ("tool --password -v 10.0.0.5", None),
    ("echo done / Ab1234", None),
])
def test_redact_command_replaces_only_the_secret_value(cmd, want):
    assert redact_command(cmd) == (want or cmd)


_NO_PASSWORD_P = ("mkdir", "cp", "mv", "ls", "tar", "rsync", "install", "read", "ps", "pgrep", "pkill",
                  "perl", "xxd", "netstat", "ss", "lsof", "git", "patch", "wget")
_WRAPPERS = ("sudo", "env", "time", "timeout", "nohup", "exec", "stdbuf", "proxychains", "proxychains4")


def test_the_p_of_a_command_that_takes_a_path_or_a_pid_is_left_alone():
    for cmd in _NO_PASSWORD_P:
        for line in (f"{cmd} -p run1 -x", f"{cmd} -prun1"):
            assert redact_command(line) == line, line


def test_a_wrapper_is_skipped_to_reach_the_command_it_runs():
    for wrapper in _WRAPPERS:
        quiet, secret = f"{wrapper} tar -pxf backup.tar", f"{wrapper} sshpass -p {_PW} ssh u@h"
        assert redact_command(quiet) == quiet, wrapper
        assert redact_command(secret) == f"{wrapper} sshpass -p *** ssh u@h", wrapper


def test_a_p_value_that_is_a_port_a_path_or_a_url_is_no_password():
    for value in ("22", "22,80", "T:80,U:53", "-", "/var/tmp/x", "./x", "../x", "~/x", "~", "http://h/x"):
        for line in (f"tool -p {value} host", f"tool -p{value} host"):
            assert redact_command(line) == line, line


def test_a_jwt_is_flagged_by_the_length_of_each_of_its_three_parts():
    def jwt(head, payload, signature):
        return f"eyJ{'a' * head}.{'b' * payload}.{'c' * signature}"
    assert looks_like_secret(jwt(10, 10, 6)) == "JWT"
    assert [looks_like_secret(jwt(*parts)) for parts in ((9, 10, 6), (10, 9, 6), (10, 10, 5))] == [None] * 3


_RANDOM = "q7Rk2ZfW9x" + "Lm4TcB8vNp" + "3HsJ6dYg"     # base64url-shaped: case and digits switch every character or two


def test_a_random_run_is_a_high_entropy_token_from_24_characters_and_3_6_bits_of_entropy():
    assert looks_like_secret(_RANDOM[:24]) == "high-entropy token"
    assert looks_like_secret(_RANDOM[:23]) is None                                  # 23 characters
    assert looks_like_secret("a1B2c3D4" * 3) is None                                # 3.0 bits


@pytest.mark.parametrize("run", [
    "setDepositAccountAlertLimit", "client_id=harbor-ledger-preprod2", "evidence/auth-rotation-race",
    "Strict-Transport-Security", "DEPOSIT_ACCOUNT_NOT_FOUND_ERROR", "appel_de_fonds_20261019094714",
    "666e50f1-9c3a-4b7e-8d21-0f5a3c9e55d7"])
def test_an_identifier_built_of_words_or_a_uuid_is_no_secret(run):
    assert looks_like_secret(f"see {run} here") is None


def test_a_random_value_in_a_key_value_pair_is_still_a_secret():
    assert looks_like_secret(f"code={_RANDOM}") == "high-entropy token"


@pytest.mark.parametrize(("text", "place"), [
    (f"The page answers.\nIts etag is {_RANDOM} on each reply", '28 characters at line 2, character 13, after "Its etag is", before "on each reply"'),
    (f"at https://cdn.test:80{_RANDOM}.js, build 41", '30 characters at line 1, character 21, after "at", before "build …"'),
    (f"pw q7&{_RANDOM}!x9 q7Rk2ZfW kept", '28 characters at line 1, character 7, after "pw", before "… kept"'),
    (f"password: hunter then {_RANDOM}", '28 characters at line 1, character 23, after "password: … …"'),
    (f"the password is hunter {_RANDOM} staple", '28 characters at line 1, character 24, after "the password … …"'),
    (f"it takes token={_RANDOM} staple", '34 characters at line 1, character 10, after "it takes"'),
    (f"sent {'xoxb' + '-abcdefghij'} {_RANDOM}", '15 characters at line 1, character 6, after "sent"'),
    (f"api_key={_RANDOM}", "36 characters at line 1, character 1"),
    (f"it reads -----BEGIN RSA PRIVATE KEY-----\n{_RANDOM}\n-----END RSA PRIVATE KEY-----", '31 characters at line 1, character 10, after "it reads"')])
def test_a_refusal_says_where_a_secret_stands_and_nothing_of_it_or_of_a_secret_beside_it(text, place):
    """Line, character, length and nearby prose: no part of its word, of a value a redaction hides, of what follows a
    key's header or a password's name, or of a piece a space parts from it."""
    said = secret_place(text)
    assert said is not None and said.partition(", ")[2] == place
    assert said.partition(", ")[0] == looks_like_secret(text) and looks_like_secret(said) is None == secret_place("etag q7Rk2Z…")


_H32 = "eb51d3720f63b2b99a61c5dc50407410"
_H64 = _H32 + "7c2f9ae1d04b83565f1e9a20c4d7b3e8"
_H128 = _H64 + "3a91f0c6e2b5d8470f6c1a9e3b2d5f78a0e4c7b1d9f2a6e3c8b4d0f7a1e5c9b2"


def test_a_content_hashed_asset_name_and_a_hyphenated_slug_path_are_no_secret():
    """An asset name is a `-`/`_`-joined name and 8 to 64 hex before its extension: `chunk-ui-kit-v2-r3-<hex>` reads
    as a token without the extension, so its 8-hex name is an identifier by the asset rule alone."""
    for text in ("loaded /assets/entry-eb51d3720f63b2b99a61c5dc50407410.js", "entry-eb51d3720f63b2b99a61c5dc50407410.js",
                 "see evidence/logic/b1-refunds-after-swap-a1.txt", "b1-refunds-after-swap-a1-second-check",
                 f"loaded /assets/entry-{_H64}.js", f"chunk-ui-kit-v2-r3-{_H32[:8]}.js", f"vendor_{_H32}.js"):
        assert looks_like_secret(text) is None, text
        assert redact_secret_text(text) == text, text
    assert looks_like_secret(f"chunk-ui-kit-v2-r3-{_H32[:8]}") == "high-entropy token"
    assert looks_like_secret(f"vendor_{_H32}") == "high-entropy token"


def test_a_hash_or_slug_exemption_never_lets_a_real_token_through():
    h32 = "eb51d3720f63b2b99a61c5dc50407410"
    assert looks_like_secret(f"entry-{h32}") == "high-entropy token"                # no extension: not an asset name
    assert looks_like_secret(h32 + ".js") == "32-hex hash"                          # a bare hash is still one
    assert looks_like_secret(f"api_key=entry-{h32}.js") == "high-entropy token"    # a key=value run is judged whole
    assert looks_like_secret(f"token={_RANDOM}-refunds-after") == "high-entropy token"
    assert looks_like_secret("ghp_" + _RANDOM + "Qw") == "high-entropy token"
    assert looks_like_secret("AKIA" + "IOSFODNN7EXAMPLE") == "AWS access key id"
    assert looks_like_secret("evidence/" + _RANDOM + ".txt") == "high-entropy token"
    assert looks_like_secret(f"entry-{_H64}a.js") == "high-entropy token"        # 65 hex: past the asset name's run
    assert looks_like_secret(f"entry-{_H128}.js") == "high-entropy token"
    assert looks_like_secret(f"chunk-ui-kit-v2-r3-{_H32[:7]}.js") == "high-entropy token"   # 7 hex: short of it


@pytest.mark.parametrize(("prefix", "body"), [
    ("xoxb-", "123456789012-1234567890123-" + "abcdefghijklmnopqrstuvwx"), ("xoxp-", "1" * 12 + "-" + "a" * 32),
    ("xapp-", "1-A0123456789-" + "1" * 13), ("sk-ant-", "api03-" + "a" * 40), ("sk-proj-", "a" * 48), ("sk-", "a" * 48),
    ("sk-or-v1-", "a" * 64), ("gsk_", "a" * 52), ("xai-", "a" * 80), ("pplx-", "a" * 48), ("hf_", "a" * 34),
    ("AIza", "a" * 35), ("ghp_", "a" * 36), ("github_pat_", "a" * 22 + "_" + "b" * 59), ("glpat-", "a" * 20),
    ("sk_live_", "a" * 24), ("SG.", "a" * 22 + "." + "b" * 43), ("r8_", "a" * 37), ("nvapi-", "a" * 64),
    ("GOCSPX-", "a" * 28), ("ya29.", "a" * 60), ("gldt-", "a" * 20), ("1234567890:AA", "a" * 33), ("npm_", "a" * 36),
    ("pypi-", "a" * 60), ("dckr_pat_", "a" * 27), ("hvs.", "a" * 24), ("dop_v1_", "a" * 64), ("dapi", "a" * 32),
    ("shpat_", "a" * 32), ("ATATT3", "a" * 60), ("glsa_", "a" * 32 + "_" + "b" * 8)])
def test_a_key_issued_under_a_providers_prefix_is_a_secret_whatever_its_letters(prefix, body):
    """Some keys, such as Slack tokens, have blocks that read as words or numbers and must not pass for that."""
    key = prefix + body
    for text in (key, f"found {key} in app.js", f'"{key}"', f"https://h.test/?k={key}&x=1"):
        assert looks_like_secret(text) == "provider key", text
        assert key not in redact_secret_text(text), text


@pytest.mark.parametrize("text", [
    "hf_hub_download_with_retry_and_cache_dir", "sk-learn-pipeline-with-many-steps", "desk-proj-refunds-after-the-swap",
    "task-ant-colony-optimisation-benchmark", "the xox- prefix of a Slack token", "sk_live_ keys are Stripe's", "SG.north.europe",
    "npm_config_registry_for_the_internal_mirror", "pypi-simple-index-of-the-build", "glibc-2-39-with-the-fix",
    "global-refunds-after-the-swap-check", "gluster-volume-heal-full-report-of-node", "10.0.0.5:AAPL"])
def test_a_name_that_only_begins_like_a_providers_key_is_none(text):
    assert looks_like_secret(text) is None and redact_secret_text(text) == text


_DIGESTS = {40: "2fd4e1c67a2d28fced849ee1bb76e7391b93eb12", 64: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            128: "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f"
                  "63b931bd47417a81a538327af927da3e"}


@pytest.mark.parametrize("length", sorted(_DIGESTS))
def test_a_bare_digest_length_hex_run_is_a_secret_and_a_labelled_one_is_an_identifier(length):
    run = _DIGESTS[length]
    assert looks_like_secret(f"found {run} in the dump") == f"{length}-hex run with no digest label"
    assert looks_like_secret(f"api_key={run}") is not None                          # a key=value run is judged as a whole
    for label in ("sha1", "sha256", "SHA-512", "md5sum", "hash", "checksum", "digest", "commit"):
        assert looks_like_secret(f"{label} {run}") is None, label
        assert looks_like_secret(f"{label}: {run}") is None, label


def test_a_digest_label_covers_only_its_own_line():
    run = _DIGESTS[64]
    assert looks_like_secret(f"sha256 of the file below\n{run}") == "64-hex run with no digest label"
    assert looks_like_secret(f"{run}\nsha256 of the file above") == "64-hex run with no digest label"
    assert looks_like_secret(f"first line\nsha256 {run}\nlast line") is None


def test_a_word_that_only_contains_a_digest_label_does_not_label_the_line():
    assert looks_like_secret(f"passwordhash2 {_DIGESTS[64]}") == "64-hex run with no digest label"


def test_hex_of_other_lengths_is_unchanged():
    assert looks_like_secret("31d6cfe0d16ae931b73c59d7e0c089c0") is not None
    assert looks_like_secret("deadbeef" * 3) is None                                 # 24 hex
    assert looks_like_secret("0123456789abcdef" * 3 + "01234567") is None             # 56 hex


def test_redaction_follows_the_same_digest_rule_and_judges_a_path_segment_by_its_line():
    run = _DIGESTS[40]
    assert redact_secret_text(f"leaked {run}") == f"leaked {REDACTED_SECRET}"
    assert redact_secret_text(f"git commit {run}") == f"git commit {run}"
    assert redact_secret_text(f"cat evidence/{run}") == f"cat {REDACTED_SECRET}"
    assert redact_secret_text(f"sha1 of evidence/{run}") == f"sha1 of evidence/{run}"
    # the label counts on the line as written, inside what another rule redacts too
    assert redact_secret_text(f"password_hash: sha1 {run}") == f"password_hash: {REDACTED_SECRET} {run}"
    assert redact_secret_text(f"sha1 below\n{run} {run}\ncommit {run} {run}\n{run}") == (
        f"sha1 below\n{REDACTED_SECRET} {REDACTED_SECRET}\ncommit {run} {run}\n{REDACTED_SECRET}")


def test_a_file_path_is_judged_per_segment_and_a_secret_segment_redacts_the_whole_path():
    for root in ("/var", "evidence", "loot"):
        readable = f"{root}/web_enum_results/gobuster-dir-scan"
        assert redact_secret_text(f"ls {readable}") == f"ls {readable}", root
        assert redact_secret_text(f"cat {root}/{_RANDOM}") == f"cat {REDACTED_SECRET}", root


def test_a_private_key_block_is_redacted_whole_to_its_end_line_or_the_end_of_the_text():
    body = "ab12\ncd34"                                  # lines too short to be tokens of their own
    for kind in ("PRIVATE KEY", "RSA PRIVATE KEY", "OPENSSH PRIVATE KEY"):
        begin, end = f"-----BEGIN {kind}-----", f"-----END {kind}-----"
        terminated = redact_secret_text(f"id_rsa:\n{begin}\n{body}\n{end}\nafter")
        assert terminated == f"id_rsa:\n{REDACTED_SECRET}\nafter", kind
        assert redact_secret_text(f"id_rsa:\n{begin}\n{body}") == f"id_rsa:\n{REDACTED_SECRET}", kind


def test_an_aws_access_key_id_is_flagged_by_its_akia_or_asia_prefix():
    for prefix in ("AKIA", "ASIA"):
        assert looks_like_secret(f"key {prefix}A1B2C3D4E5F6G7H8 ok") == "AWS access key id", prefix


@pytest.mark.parametrize("key", [
    "password", "pass", "passwd", "passphrase", "pwd", "secret", "token", "api_key", "api-key", "apikey",
    "client_secret", "DB_PASSWORD", "SSHPASS"])
def test_a_value_after_a_credential_keyword_is_redacted_in_prose_and_in_commands(key):
    assert redact_secret_text(f"{key}: x1y") == f"{key}: {REDACTED_SECRET}"
    assert redact_command(f"{key}=x1y") == f"{key}=***"


def test_a_quoted_value_after_a_credential_keyword_is_redacted_with_its_spaces():
    for text in ('password="two words"', "password='two words'"):
        assert redact_secret_text(text) == f"password={REDACTED_SECRET}", text


_PROSE_AFTER_A_KEYWORD = [
    "unclosed token: line 1, column 15", "token: expired", "the secret: nothing",
    "token: expired, retrying in 5s", "token: None", "Token: Invalid", "TOKEN: EXPIRED", "secret: null",
    "secret: missing.", "token: undefined", 'level=warn msg="invalid token: malformed"',
    "csrf token: none found in the form", "the JWT secret: unknown so far",
    "2026-11-23 10:02:11 WARN auth refresh token: missing, falling back to login",
    "the secret: nothing\nthe token: unknown", "unclosed token: line 1.", "unexpected token: line 7; giving up",
]
# (before, the value that is replaced, after): each is the shape of `token: expired` but for one trait
_SECRET_AFTER_A_KEYWORD = [
    # a word nobody reports a credential's state with, in every position and letter case
    ("token: ", "root", ""), ("token: ", "admin", ""), ("Token: ", "Changeme", ""), ("secret: ", "changeme", ""),
    ("  secret: ", "swordfish", ""), ("the vault token: ", "root", ""), ("the JWT signing secret: ", "secret", ""),
    ("token: ", "qzxwvkpj", ""), ("secret: ", "correct", " horse battery staple"), ("token: ", "expiredx", ""),
    ("token: ", "line", ""), ("token: ", "line", " 1x"), ("token: ", "line", "\n1"), ("unexpected token: ", "punc", " (})"),
    # a state after a password keyword, a keyword inside an identifier or a header name, or one glued to a bracket
    ("password: ", "none", ""), ("the password: ", "unknown", " so far"), ("passphrase: ", "empty", ""),
    ("client_secret: ", "none", ""), ("client-secret: ", "null", ""), ("jwt.secret: ", "unset", ""),
    ("X-Auth-Token: ", "expired", ""), ("api_key: ", "missing", ""), ("(token: ", "expired)", ""),
    ("curl -H 'token: ", "invalid", "' https://h/"),
    # a state after `=` or a colon with no whitespace, a quoted one, and one that does not end its run
    ("token=", "expired", ""), ("?token=", "none", "&next=/"), ("token:", "expired", ""), ("token: ", '"expired"', ""),
    ("secret: ", "'none'", ""), ("token: ", "expired-2026", ""), ("token: ", "null", "&x=1"),
    # a state or line number in non-ASCII letters or digits, a number that goes on, a value on the next line
    ("token: ", "un\u212anown", ""), ("token: ", "line", " \u0661\u0662"), ("token: ", "line", " 1.2"),
    ("token: ", "line", " 12:abc9"), ("token:\n", "expired", ""),
]


@pytest.mark.parametrize("text", _PROSE_AFTER_A_KEYWORD)
def test_a_reported_state_or_a_parser_location_after_a_bare_token_or_secret_keyword_is_left_as_written(text):
    assert redact_secret_text(text) == text


@pytest.mark.parametrize(("before", "value", "after"), _SECRET_AFTER_A_KEYWORD)
def test_every_other_value_after_a_credential_keyword_stays_redacted(before, value, after):
    assert redact_secret_text(before + value + after) == before + REDACTED_SECRET + after


def test_a_command_line_keeps_no_word_after_a_credential_keyword():
    assert redact_command("echo token: expired") == "echo token: ***"


# (text, its redacted form): a text that holds a credential next to a reported state, a reference, a line number or a
# private-key block
_COMPOSED = [
    ("token: expired [secret: evidence/provided/api.token] secret: nothing",
     "token: expired [secret: evidence/provided/api.token] secret: nothing"),
    ("[secret: ref:api]token: expired", "[secret: ref:api]token: expired"),
    (f"clone https://jdoe:{_MYSQL}@github.com/x token: expired",
     f"clone https://jdoe:{REDACTED_SECRET}@github.com/x token: expired"),
    (f"token: expired\"{_RANDOM}", f"token: {REDACTED_SECRET}"),
    (f"password: {_RANDOM} token: line 1", f"password: {REDACTED_SECRET} token: line 1"),
    (f"token: line 1-{_RANDOM}", f"token: {REDACTED_SECRET} {REDACTED_SECRET}"),
    (f"token: line {_H32}", f"token: {REDACTED_SECRET} {REDACTED_SECRET}"),
    ("token: line " + "1234567890" * 4, f"token: {REDACTED_SECRET} {REDACTED_SECRET}"),
    ("id_rsa:\n-----BEGIN " + f"PRIVATE KEY-----\nab12\nsecret: {_H32}", f"id_rsa:\n{REDACTED_SECRET}"),
    # the quote before `token` closes the value before it, and `token` the quote of a key
    ("secret: 'a 'token': 'expired'", f"secret: {REDACTED_SECRET}token': {REDACTED_SECRET}"),
    # an exempt word names a pair as any word does
    ("token: expired / user42 / " + "Pass" + "w0rd9", f"token: expired / {REDACTED_SECRET} / {REDACTED_SECRET}"),
    # a reference written like the word an exempt value is held under stays a reference
    ("token: expired [secret: kept0123456789abcdefx0]", "token: expired [secret: kept0123456789abcdefx0]"),
]


def test_with_a_mark_of_its_own_a_reported_state_is_redacted_like_any_value():
    assert redact_secret_text("token: expired / " + "Pass" + "w0rd9", mark="REDACTED") == "token: REDACTED / REDACTED"


@pytest.mark.parametrize("text", [
    *_PROSE_AFTER_A_KEYWORD,
    *("".join(parts) for parts in _SECRET_AFTER_A_KEYWORD),
    *(text for text, _ in _COMPOSED),
    "login svc_admin / " + "Pass" + "w0rd9 ok", f"Authorization: Bearer {_BEARER}",
])
def test_redacting_a_redacted_text_changes_nothing(text):
    once = redact_secret_text(text)
    assert redact_secret_text(once) == once


def test_an_authorization_credential_is_redacted_whatever_its_scheme_and_shape():
    mark = REDACTED_SECRET
    for scheme in ("Bearer", "Basic", "Digest", "NTLM", "Negotiate", "Token"):
        assert redact_secret_text(f"Authorization: {scheme} a1b2c3") == f"Authorization: {scheme} {mark}"
    for value in ("123456", "ab_cd", "abc.def", "dXNlcjpwdw=="):      # a digit, _, a dot, base64 padding
        assert redact_secret_text(f"Authorization: Bearer {value}") == f"Authorization: Bearer {mark}", value
    assert redact_secret_text("Proxy-Authorization: Basic a1b2c3") == f"Proxy-Authorization: Basic {mark}"


_PROSE = [
    ("the Bearer header is missing", None),
    ("login svc_admin / " + "Pass" + "w0rd9 ok", f"login svc_admin / {REDACTED_SECRET} ok"),
    ("u / a1b2c3", f"u / {REDACTED_SECRET}"), ("d / Pw123", None),
    (f"clone https://jdoe:{_MYSQL}@github.com/x", f"clone https://jdoe:{REDACTED_SECRET}@github.com/x"),
]
_M = REDACTED_SECRET
_PAIR_PW, _BASIC = "Pass" + "w0rd9", "dXNlcjpw" + "dw=="
_KEY_BEGIN, _KEY_END = "-----BEGIN " + "RSA PRIVATE KEY-----", "-----END " + "RSA PRIVATE KEY-----"


_QUOTED_KEY = [
    (f'{{"password": "{_PW}"}}', f'{{"password": {_M}}}'),
    (f'{{"token":"{_WORD}"}}', f'{{"token":{_M}}}'),
    (f"{{'password': '{_PW}', 'user': 'jdoe'}}", f"{{'password': {_M}, 'user': 'jdoe'}}"),
    (f'"password" : "{_MYSQL} with \\" inside"', f'"password" : {_M}'),
    # an unquoted value runs to the next whitespace
    (f'{{"password": {_MYSQL}}}', f'{{"password": {_M}'),
    (f'{{"user": "jdoe", "password": {_MYSQL}, "n": 1}}', f'{{"user": "jdoe", "password": {_M} "n": 1}}'),
    # a JSON text inside a JSON string: the key and the value stand in escaped quotes, closed or not
    (f'{{"a":"{{\\"password\\": \\"{_PW}\\"}}"}}', f'{{"a":"{{\\"password\\": {_M}}}"}}'),
    (f'{{"a":"{{\\"password\\": \\"{_PW}', f'{{"a":"{{\\"password\\": {_M}'),
]
_UNCLOSED = [
    # a quote that never closes: the value runs to the end of its line
    (f"password: '{_MYSQL} and more\nnext line", f"password: {_M}\nnext line"),
    (f'password: "{_MYSQL} rest', f"password: {_M}"),
    # nothing but whitespace ends an unquoted value
    *((f"secret: correct{cut}{_WORD} after", f"secret: {_M} after") for cut in "&'\",;]"),
    (f"u / {_PAIR_PW} secret: x]", f"u / {_M} secret: {_M}"),
    (f"password={_MYSQL}&{_WORD}", f"password={_M}"),
    # but for the `&` before the next pair of a query string, the quote that closes the string the pair stands in
    # and a full stop
    (f"password={_MYSQL}&user=jdoe", f"password={_M}&user=jdoe"),
    (f"https://h/login?user=jdoe&password={_MYSQL}&next=/", f"https://h/login?user=jdoe&password={_M}&next=/"),
    (f'msg="bad password: {_MYSQL}"', f'msg="bad password: {_M}"'),
    (f"{{'note': 'password: {_MYSQL}'}}", f"{{'note': 'password: {_M}'}}"),
    (f"the password: {_MYSQL}.", f"the password: {_M}."),
    # a quote that closes the string the key stands in opens no value
    ('grep "password=" /etc/app.conf', None), ("grep -r 'token:' src", None),
]
def test_a_keyword_in_a_camel_case_or_suffixed_key_names_a_secret_and_one_inside_a_longer_word_does_not():
    for key in ("clientSecret", "accessToken", "passwordValue", "password_value", "PGPASSWORD", "userPwd", "userPass",
                "token2", "secret-key", "apiKeyId"):
        assert redact_secret_text(f"{key}: x1y") == f"{key}: {_M}", key
        assert redact_secret_text(f'{{"{key}": "x1y"}}') == f'{{"{key}": {_M}}}', key
        assert redact_command(f"{key}=x1y") == f"{key}=***", key
    for text in ("tokens: 12", "passes: 3", "compass: north", "pass_count: 3", "max_tokens: 4096", "secrets: 2",
                 "OLDPWD=/root", "bypass=1", "passwordless: true"):
        assert redact_secret_text(text) == text and redact_command(text) == text, text


def test_a_reported_state_is_left_only_after_a_bare_token_or_secret_key_and_stands_where_the_mark_would():
    assert redact_secret_text("token: expired") == "token: expired"
    for before in ('"token": ', "'secret': ", "accessToken: ", "token_state: ", "secretKey: "):
        assert redact_secret_text(f"{before}expired") == before + _M, before
    assert redact_secret_text('{"token": "expired"}') == f'{{"token": {_M}}}'
    assert redact_secret_text('password: "the token: expired"') == f"password: {_M}"
    # what follows the word is read as it is after a mark
    assert redact_secret_text(f"token: expired / {_PAIR_PW}") == f"token: expired / {_M}"
    assert redact_secret_text(f"token: qzxwvkpj / {_PAIR_PW}") == f"token: {_M} / {_M}"


def test_a_value_that_only_begins_with_the_mark_of_a_command_is_a_value():
    for value in ("***abc", "*****", "***x***"):
        assert redact_secret_text(f"password: {value}") == f"password: {_M}", value
    assert redact_secret_text("Authorization: Bearer ***a1b2") == f"Authorization: Bearer {_M}"
    for text in ("password: ***", "curl -d '{\"password\": ***}' http://h/", "password=***&user=jdoe",
                 "Authorization: Bearer ***"):
        assert redact_secret_text(text) == text, text


@pytest.mark.parametrize("text", [
    "token_settings:\n  secret: Hunter2x", "jwtToken:\n  secret: Hunter2x", "password_reset:\n  token: Hunter2x",
    "passwordPolicy:\n  password: Hunter2x", "password: token: Hunter2x", "clientSecret: {secret: Hunter2x}",
    "clientSecret:\n  {secret: Hunter2x}", '"clientSecret": {secret: Hunter2x}', "--secret-key={password: Hunter2x}",
    "clientSecret: [password: Hunter2x]", 'clientSecret: {"secret": "Hunter2x"}', "clientSecret: {'secret': 'Hunter2x'}",
    '{"clientSecret": {"secret": "Hunter2x"}}', 'clientSecret: ["password": Hunter2x]'])
def test_a_secret_nested_under_a_key_that_names_one_is_redacted(text):
    """A secret's key that stands as the value of another, on the same line or the next, does not leave
    the inner value shown beside the outer key's mark."""
    assert "Hunter2x" not in redact_secret_text(text), text


def test_a_command_s_mark_closed_by_a_quote_or_a_backtick_is_already_redacted():
    """`redact_command` output quoted in prose (a delete guard's step) is left as it is: redacting it again changes
    nothing."""
    for text in ("step `rm -rf /var/www/token=***`", "ran 'curl -u x --password=***'", 'ran "mysql --password=***"'):
        assert redact_secret_text(text) == text, text


_QUOTED_HEADER = [
    (f'{{"Authorization": "Basic {_BASIC}"}}', f'{{"Authorization": "Basic {_M}"}}'),
    (f"{{'Authorization': 'Bearer {_BEARER}'}}", f"{{'Authorization': 'Bearer {_M}'}}"),
    (f'{{\\"Proxy-Authorization\\": \\"Bearer {_BEARER}\\"}}', f'{{\\"Proxy-Authorization\\": \\"Bearer {_M}\\"}}'),
    (f'"authorization":"{_BASIC}"', f'"authorization":"{_M}"'),
]
@pytest.mark.parametrize(("cmd", "want"), [
    (f"curl -d '{{\"password\": \"{_PW}\"}}' http://h/login", "curl -d '{\"password\": ***}' http://h/login"),
    (f'curl -d "{{\\"password\\": \\"{_PW}\\"}}" http://h/login', 'curl -d "{\\"password\\": ***}" http://h/login'),
    (f"curl -d '{{\"user\":\"jdoe\",\"clientSecret\":\"{_MYSQL}\",\"n\":1}}' http://h/",
     "curl -d '{\"user\":\"jdoe\",\"clientSecret\":***,\"n\":1}' http://h/"),
    (f"curl -H '{{\"Authorization\": \"Basic {_BASIC}\"}}' http://h/", "curl -H '{\"Authorization\": \"Basic ***\"}' http://h/"),
    (f"PGPASSWORD={_MYSQL} psql -h 10.0.0.5 app", "PGPASSWORD=*** psql -h 10.0.0.5 app"),
    # no reported state is exempt in a command
    ("curl -d '{\"token\": \"expired\"}' http://h/", "curl -d '{\"token\": ***}' http://h/"),
    ("echo 'token: expired'", "echo 'token: ***'"),
])
def test_a_command_s_quoted_pair_is_redacted_and_redacting_it_again_changes_nothing(cmd, want):
    assert redact_command(cmd) == want
    assert redact_command(want) == want


_YAML = [
    (f"db:\n  password: |\n    {_MYSQL}\n    second line\n\n    third\n  user: jdoe\n",
     f"db:\n  password: |\n    {_M}\n    {_M}\n\n    {_M}\n  user: jdoe\n"),
    (f"password: >-\n  {_MYSQL}\nuser: jdoe", f"password: >-\n  {_M}\nuser: jdoe"),
    (f"- token: |\n    {_WORD}\n  user: jdoe", f"- token: |\n    {_M}\n  user: jdoe"),
    (f"password:\n  - {_MYSQL}\n  - {_WORD} two\nuser: jdoe", f"password:\n  - {_M}\n  - {_M}\nuser: jdoe"),
    (f"password:\n- {_MYSQL}\nuser: jdoe", f"password:\n- {_M}\nuser: jdoe"),
    (f"password:\n  {_MYSQL}\nuser: jdoe", f"password:\n  {_M}\nuser: jdoe"),
]
_YAML_CRLF = [
    (f"db:\r\n  password: |\r\n    {_MYSQL}\r\n    \r\n\r\n    {_WORD} two\r\n  user: jdoe\r\n",
     f"db:\r\n  password: |\r\n    {_M}\r\n    \r\n\r\n    {_M}\r\n  user: jdoe\r\n"),
    (f"password: >- # note\r\n  {_MYSQL}\r\n\r\n  {_WORD}\r\nuser: jdoe", f"password: >- # note\r\n  {_M}\r\n\r\n  {_M}\r\nuser: jdoe"),
    (f"password:\r\n  - {_MYSQL}\r\n\r\n  - {_WORD} two\r\nuser: jdoe", f"password:\r\n  - {_M}\r\n\r\n  - {_M}\r\nuser: jdoe"),
]
_SPACED = [
    (f"login svc_admin  /  {_PAIR_PW} ok", f"login svc_admin  /  {_M} ok"),
    (f"svc_admin\t/ {_PAIR_PW}", f"svc_admin\t/ {_M}"),
    (f"password: {_MYSQL} / {_PAIR_PW}", f"password: {_M} / {_M}"),
    (f"jdoe / a1b2c3 / {_PAIR_PW}", f"jdoe / {_M} / {_M}"),
    ("cd /\npython3 run.py", None),                         # a line break separates no pair
]
_REDACTED = {
    "a credential beside a state, a reference, a line number or a key block": _COMPOSED,
    "a pair or a userinfo in prose, plain words left": _PROSE, "a quoted key": _QUOTED_KEY,
    "a value not closed or not quoted, to its end": _UNCLOSED, "a header as a quoted pair": _QUOTED_HEADER,
    "a yaml value below its key, line by line": _YAML, "the same with CRLF line ends, each kept": _YAML_CRLF,
    "a pair of any spacing, and after a name another rule redacts": _SPACED}


@pytest.mark.parametrize(("text", "want"), [pytest.param(text, want or text, id=f"{case} {n}")
                                            for case, texts in _REDACTED.items() for n, (text, want) in enumerate(texts)])
def test_a_secret_is_redacted_whole_where_it_stands_and_the_text_around_it_is_left(text, want):
    """A mark stands for each secret, and a text already redacted is left as it is."""
    assert redact_secret_text(text) == want
    assert redact_secret_text(want) == want


def test_a_rule_reads_the_text_as_written_and_never_the_mark_of_another():
    block = f"{_KEY_BEGIN}\nab12\ncd34\n{_KEY_END}"
    assert redact_secret_text(f"secret: {block}\nafter") == f"secret: {_M}\nafter"
    assert redact_secret_text(f"id_rsa: {_KEY_BEGIN}\nab12 [secret: ref:a] cd34") == f"id_rsa: {_M}[secret: ref:a]{_M}"
    assert redact_secret_text('password: "abc [secret: ref:a] def" x') == f"password: {_M}[secret: ref:a]{_M} x"
    assert redact_secret_text(f"Authorization: Authorization: {_BASIC}") == f"Authorization: Authorization: {_M}"


_PARTS = [
    "password", "token", "secret", "pass", "pwd", "api_key", "clientSecret", "password_value", "PGPASSWORD", "Token",
    "the", "user", "x", "a1b2c3", _PAIR_PW, _MYSQL, ":", "=", ": ", " = ", "::", "=>", " ", " ", "  ", "\n", "\n  ",
    "\n- ", "\n  - ", "\t", "'", '"', '\\"', "\\'", '\\\\\\"', "\\", "&", "&user=", ",", ";", "]", "[", ")", "(", "}",
    "{", ".", "..", "!", "***", "*", REDACTED_SECRET, "[secret: ref:a]", "[secret: ", "[secret:", "expired", "none",
    "line", " 12", "line 7", "missing.", "null", " / ", "  /  ", "/", "@", "://", "http://u:pw@h/", "user:pw@",
    "Authorization", "Authorization: ", "Bearer ", "Basic ", "bearer", _BEARER, _BASIC, _RANDOM, _RANDOM[:12], _H32,
    _DIGESTS[40], _DIGESTS[64], "sha256", "commit", "hash ", "evidence/", "/var/", f"entry-{_H32}", ".js", _KEY_BEGIN,
    _KEY_END, "ab12", "AKIA" + "IOSFODNN7EXAMPLE", "eyJ" + "a" * 10 + "." + "b" * 10 + "." + "c" * 6, "|", ">-",
    "| # c", "$PW", "#", "\u00e9", "\u212a", "0", "9z"]


def test_a_first_and_a_second_redaction_leave_marks_and_references_whole_and_the_second_shows_nothing_the_first_hid():
    """Whatever keys, values, quotes, marks and references a text is made of: those marks and references stand in its
    redacted form, in order, and the rest of that form is parts of the text; so again when that form is redacted."""
    reference = re.compile(r"\[secret: [^\]\n]*\]")
    rnd = random.Random(20261204)
    texts = [
        f"sha256 {_RANDOM} {_DIGESTS[64]}", f"{_DIGESTS[64]} {_RANDOM} sha256", f"entry-{_H32}.entry-{_H32} ",
        f"token=&user={_RANDOM}", f"Authorization: Authorization: -u {_BASIC}",
        f"secret: |\n  {_KEY_BEGIN}\nab12\n{_KEY_END}\n  tail", f'password=" {_KEY_BEGIN}\nab12\n{_KEY_END} tail"',
        *("".join(rnd.choice(_PARTS) for _ in range(rnd.randint(1, 9))) for _ in range(30000))]
    for text in texts:
        once = redact_secret_text(text)
        for before, after in ((text, once), (once, redact_secret_text(once))):
            standing = iter(reference.findall(after))
            assert all(ref in standing for ref in reference.findall(before)), text
            at = 0
            for part in reference.split(after):
                at = before.find(part, at)
                assert at >= 0, text
                at += len(part)


def test_redact_tool_input_redacts_the_strings_of_dicts_and_lists_and_keeps_the_rest():
    cmd, want = CASES[0]
    given = {"command": cmd, "argv": [cmd, {"nested": cmd}], "timeout": 30, "tty": True, "cwd": None}
    assert redact_tool_input(given) == {
        "command": want, "argv": [want, {"nested": want}], "timeout": 30, "tty": True, "cwd": None}
    assert redact_tool_input(cmd) == want and redact_tool_input(7) == 7
    assert list(redact_tool_input((cmd,))) == [want]


def test_redact_values_replaces_every_literal_of_six_characters_or_more_longest_first():
    assert redact_values(f"a {_MYSQL} b abcde c", [_MYSQL, "abcde"]) == "a *** b abcde c"
    assert redact_values("pw abcdef", ["abcdef"]) == "pw ***"
    both = ["abcdef", "abcdefghij"]
    assert redact_values("abcdefghij abcdef", both) == "*** ***"      # the longer one first


def _exec(d, monkeypatch):
    svc = make_exec(EventStore(d), "pod")
    monkeypatch.setattr(svc, "sh", lambda script, **kw: (0, "tmux 3.2a\n" if script == "tmux -V" else "", ""))
    monkeypatch.setattr(svc, "shell_env_prelude", lambda: "")
    monkeypatch.setattr(svc, "_confine", lambda p: "/workspace")
    return svc


@pytest.mark.parametrize(("type_", "mode", "gated"), [("lab", "ctf", False), ("client", "supervised", True)])
def test_transcript_summaries_are_redacted_only_on_gated_types(tmp_path, monkeypatch, type_, mode, gated):
    d = lab(tmp_path, type_=type_, mode=mode)
    svc = _exec(d, monkeypatch)
    for cmd, _ in CASES:
        svc.job_start(cmd, worker_id="w1")
    svc.session_send("s1", CASES[0][0], worker_id="w1")
    rows = EventStore(d).runs.transcripts()
    ran = [want if gated else cmd for cmd, want in CASES]
    assert [r["summary"] for r in rows] == [*ran, ran[0]]


_BEFORE_A_HOST = [
    ("impacket-secretsdump 'corp/svc:{}@10.0.0.5'", "impacket-secretsdump 'corp/svc:***@10.0.0.5'"),
    ("impacket-psexec corp/svc:'{}'@10.0.0.5 whoami", "impacket-psexec corp/svc:***@10.0.0.5 whoami"),
    ("impacket-wmiexec \"corp/svc:{}\"@dc01.corp.test", "impacket-wmiexec \"corp/svc:***\"@dc01.corp.test"),
    ("impacket-mssqlclient svc:{}@db.corp.test -windows-auth", "impacket-mssqlclient svc:***@db.corp.test -windows-auth"),
    ("curl 'ftp://svc:{}@10.0.0.5:2121/pub/a@b.txt'", "curl 'ftp://svc:***@10.0.0.5:2121/pub/a@b.txt'")]


@pytest.mark.security
@pytest.mark.parametrize("password", ["P@ss" + "w0rd!", "a@b@" + "c", "pa:" + "ss", "pa/" + "ss", "9/" + "x@:y"])
def test_c3_a_password_before_a_host_is_masked_to_the_last_at_sign_whatever_it_holds(tmp_path, monkeypatch, password):
    """C3: a command's `account:password@host` keeps the account and the host and no part of the password, in the jobs
    index of a gated type and in free text. A URL's own password holds no bare `/`."""
    d = lab(tmp_path, type_="client", mode="supervised")
    svc = _exec(d, monkeypatch)
    cases = [(cmd.format(password), want) for cmd, want in _BEFORE_A_HOST if "://" not in cmd or "/" not in password]
    for cmd, _ in cases:
        svc.job_start(cmd, worker_id="w1")
    assert [r["summary"] for r in EventStore(d).runs.transcripts()] == [want for _, want in cases]
    for cmd, want in cases:
        assert redact_free_text(cmd) == want.replace("***", REDACTED_SECRET)
        assert redact_command(want) == want


@pytest.mark.parametrize("cmd", [
    "ssh -J bob@10.0.0.4:22,bob@10.0.0.5:2222 root@10.0.0.6", "scp -P 22 a.txt bob@10.0.0.5:/tmp/a@b",
    "git clone git@github.com:acme/app.git", "git clone ssh://git@git.acme.test:7999/acme/app.git",
    "pip install git+https://github.com/acme/app@v1.2", "curl http://10.0.0.5:8080/users/bob@acme.test",
    "curl 10.0.0.5:8080/users/bob@acme.test", "curl web.acme.test:8080/a:b/bob@acme.test",
    "curl -e 'Referer:https://www.acme.test/u/bob@acme.test' https://www.acme.test/",
    "sqlmap -d jdbc:mysql://10.0.0.5/db?user=bob@acme.test", "swaks --to bob@acme.test --server 10.0.0.5",
    "echo mailto:bob@acme.test,amy@corp.test", f"docker pull nginx:1.25@sha256:{'ab' * 32}",
    f"docker pull 10.0.0.5:5000/acme/app:1.2@sha256:{'ab' * 32}",
    "aws iam get-user --arn arn:aws:sts::123456789012:assumed-role/ops/bob@acme.test",
    "impacket-GetNPUsers corp.test/bob@10.0.0.5 -no-pass"])
def test_an_address_with_an_at_sign_and_no_password_keeps_its_host(cmd):
    """What the reader of a command needs stays: an ssh, git or mail address, a URL whose path holds `@`, an image tag
    with its digest (whose hex, with a digest label, is an identifier)."""
    assert redact_command(cmd) == cmd


def _sink(d, *, redact_secrets: bool, worker: str = "w"):
    """A telemetry sink writing the coordinator.log of `d`."""
    return Telemetry(d, lambda m: None, redact_secrets=redact_secrets).sink(worker)


def _provided(d, *secrets):
    from magi.engagement.loader import ProvidedSecret, read_doc, save_provided_creds, write_engagement
    doc = read_doc(d)
    save_provided_creds(d, doc, [ProvidedSecret("password", u, s, None, ()) for u, s in secrets])
    write_engagement(d, doc)


def _tool_results(d, *texts):
    sink = _sink(d, redact_secrets=False, worker="scout-1")
    for t in texts:
        sink(SessionEvent("tool_result", t))
    return log_texts(d)


def test_provided_credential_value_is_redacted_in_coordinator_log_on_every_type(tmp_path):
    """Also a credential added mid-run, unless shorter than `MIN_LITERAL_SECRET` (6) characters.
    A gated type redacts generic secrets too."""
    d = lab(tmp_path / "lab")
    _provided(d, ("svc_admin", "Pr0v1ded" + "Pass9"), ("bob", "bob"), ("five", "Xy7" + "pq"), ("six", "Zw8" + "rst"))
    got = _tool_results(d, f"cat evidence/provided/x\n{'Pr0v1ded' + 'Pass9'}\nuid=0", "bob logged in; nothing secret",
                        f"{'Xy7' + 'pq'} {'Zw8' + 'rst'}")
    assert got == ["cat evidence/provided/x\n***\nuid=0", "bob logged in; nothing secret", "Xy7pq ***"]

    mid = lab(tmp_path / "mid")
    pw = "Late" + "Added77"
    sink = _sink(mid, redact_secrets=False)

    async def said(text: str) -> None:
        sink(SessionEvent("text", text))
    asyncio.run(said(f"x {pw}"))
    _provided(mid, ("eve", pw))
    asyncio.run(said(f"y {pw}"))
    assert log_texts(mid) == [f"x {pw}", "y ***"]

    gated = lab(tmp_path / "gated", type_="client", mode="supervised")
    _provided(gated, ("svc", "Pr0v1ded" + "Pass9"))
    _sink(gated, redact_secrets=True)(SessionEvent("tool_result", "DB_PASSWORD=S3cr3tValue99 " + "Pr0v1ded" + "Pass9"))
    out = log_texts(gated)[-1]
    assert "S3cr3tValue99" not in out and "Pass9" not in out


def test_a_gated_coordinator_log_scrubs_provided_values_from_status_and_error_records_and_redacts_worker_free_text(
        tmp_path):
    """On a gated type, provided values are scrubbed and the prose redaction applies to worker text, thoughts
    and tool results, and to status and error records too."""
    gated = lab(tmp_path, type_="client", mode="supervised")
    pw, leak = "Pr0v1ded" + "Pass9", "DB_PASSWORD=" + "S3cr3tValue99"
    _provided(gated, ("svc", pw))
    sink = _sink(gated, redact_secrets=True)
    for kind in ("status", "error"):
        sink(SessionEvent(kind, f"login as svc with {pw} refused"))

    async def turn() -> None:
        for kind in ("text", "thought", "tool_result"):
            sink(SessionEvent(kind, f"found {leak} in the config"))
    asyncio.run(turn())
    recs = [(r["kind"], r["text"]) for r in log_records(gated)]
    assert recs[:2] == [("status", "login as svc with *** refused"), ("error", "login as svc with *** refused")]
    assert [k for k, _t in recs[2:]] == ["text", "thought", "tool_result"]
    assert all(t.startswith("found ") and REDACTED_SECRET in t and "S3cr3tValue99" not in t for _k, t in recs[2:]), recs
    for kind in ("status", "error"):
        sink(SessionEvent(kind, f"provider said {leak} at login"))
    later = [(r["kind"], r["text"]) for r in log_records(gated)][5:]
    assert [k for k, _t in later] == ["status", "error"]
    assert all(REDACTED_SECRET in t and "S3cr3tValue99" not in t for _k, t in later), later


_JWT = "ey" + "Jhbgcioijiuzi1nij9." + "eyjzdwiioiixmjmindu2nzg5ma." + "sflkxwrjsmeke2ky"      # built at run time: no literal secret


def test_a_secret_across_the_cap_is_redacted_before_the_cut_so_no_prefix_of_it_stays():
    """`cut_redacted` reads the whole text before it cuts: a cut first keeps eight characters of the token that the
    detector no longer reads as one."""
    text = "token " + "x" * 184 + " " + _JWT + " tail"
    cap = text.index(_JWT) + 8
    assert "eyJ" in text[:cap] and redact_secret_text(text[:cap]) == text[:cap]       # the cut first would leave its start
    got = cut_redacted(text, cap)
    assert "eyJ" not in got and got == redact_secret_text(text)[:cap] and len(got) == cap


def test_cut_redacted_takes_the_redaction_of_its_caller_and_keeps_its_cap_exactly():
    cmd = "curl -H 'Authorization: Bearer " + "a" * 40 + "' https://acme.example/" + "b" * 300
    got = cut_redacted(cmd, 60, redact_command)
    assert got == redact_command(cmd)[:60] and "a" * 10 not in got
    assert cut_redacted("plain text", 100) == "plain text" and cut_redacted("a\n  b", 4) == "a\n  "


def test_coordinator_log_redacts_a_secret_straddling_a_texts_limit_on_a_gated_type(tmp_path):
    """On a gated type the token is replaced whole before the text is split into records of 2000 characters;
    a lab's records are the text as it came."""
    text = "z" * 1992 + " " + _JWT + " tail"

    async def turn(sink) -> None:
        sink(SessionEvent("text", text))
    for d, gated in ((lab(tmp_path / "lab"), False), (lab(tmp_path / "bb", type_="bugbounty", mode="supervised"), True)):
        asyncio.run(turn(_sink(d, redact_secrets=gated)))
        texts = [r["text"] for r in log_records(d) if r["kind"] == "text"]
        want = redact_secret_text(text) if gated else text
        assert texts == [want[at:at + 2000] for at in range(0, len(want), 2000)]
        assert ("eyJ" in "".join(texts)) is not gated


@pytest.mark.parametrize(("type_", "mode", "gated"), [("lab", "ctf", False), ("client", "supervised", True)])
@pytest.mark.parametrize("kind", ["text", "thought"])
@pytest.mark.parametrize("flush", ["next event", "task end"])
def test_a_text_streamed_in_fragments_is_redacted_whole_before_its_records_are_split(tmp_path, type_, mode, gated,
                                                                                    kind, flush):
    """No fragment alone reads as a secret: the streamed text is redacted whole, at the next event of another kind
    or at the task's end, and only then cut into records of 2000 characters."""
    d = lab(tmp_path, type_=type_, mode=mode)
    pw, spaced = "Pr0v1ded" + "Pass9", "Quartz" + " 7781!"
    _provided(d, ("svc", pw), ("ops", spaced))
    pad = "the scout mapped the web root and " * 120
    head = pad[:1990] + f" token {_JWT} works; logged in as svc with password: {_MYSQL}pass! as "
    said = head + pad[:3995 - len(head)] + pw + f" done; ops logs in with password: {spaced} and more."
    assert said.index(_JWT) < 2000 < said.index(_JWT) + len(_JWT) and said.index(pw) < 4000 < said.index(pw) + len(pw)
    parts = [said[i:i + 7] for i in range(0, len(said), 7)]
    assert [redact_secret_text(p) for p in parts] == parts

    async def stream() -> None:
        sink = _sink(d, redact_secrets=gated)

        async def turn() -> None:
            for p in parts:
                sink(SessionEvent(kind, p))
            if flush == "next event":
                sink(SessionEvent("tool_call", "mcp__magi__exec", {"input": {"command": "id"}, "tool_call_id": "1"}))
        await asyncio.create_task(turn())
    asyncio.run(stream())
    texts = [r["text"] for r in log_records(d) if r["kind"] == kind]
    if gated:
        want = (said.replace(_JWT, REDACTED_SECRET).replace(f"{_MYSQL}pass!", REDACTED_SECRET).replace(pw, "***")
                .replace(spaced, REDACTED_SECRET))
    else:
        want = said.replace(pw, "***").replace(spaced, "***")
    assert texts == [want[at:at + 2000] for at in range(0, len(want), 2000)]
    assert not [t for t in texts for s in (pw[:6], pw[6:], *spaced.split()) if s in t]
    assert not gated or not [t for t in texts for s in (_MYSQL, _JWT[:9], _JWT[-9:]) if s in t]


def test_a_provided_value_that_reads_as_a_key_hides_no_secret_written_after_it_on_a_gated_type(tmp_path):
    """The scrub of the value `password` and the redaction both read the text as written,
    so neither hides from the other the key it reads a secret by."""
    d = lab(tmp_path, type_="client", mode="supervised")
    found = "Hunter2" + "pass!"
    _provided(d, ("admin", "password"))
    sink = _sink(d, redact_secrets=True)
    cmd = f"mysql -u admin --password {found} -h 10.0.0.5"

    async def turn() -> None:
        sink(SessionEvent("text", f"found password: {found} in web.config"))
        sink(SessionEvent("tool_call", f"Bash: {cmd}", {"input": {"command": cmd}, "tool_call_id": "1"}))
    asyncio.run(turn())
    sink(SessionEvent("status", f"found password: {found} in web.config"))
    sink(SessionEvent("tool_result", f"DB password: {found}"))
    recs = log_records(d)
    assert [r["kind"] for r in recs] == ["text", "tool_call", "status", "tool_result"]
    held = [x for r in recs for x in (r["text"], r.get("input") or "")]
    assert not [t for t in held for s in ("Hunter2", "password") if s in t], held
    assert recs[0]["text"] == f"found ***: {REDACTED_SECRET} in web.config"
    assert recs[1]["text"] == "Bash: mysql -u admin --*** *** -h 10.0.0.5"


def test_a_secret_that_begins_with_a_provided_value_leaves_no_suffix_in_a_logged_command(tmp_path):
    """A secret a worker found that begins with a provided credential's value (`Welcome1`, then `Welcome123`) is
    replaced whole in a tool call's text and input on a gated type: no suffix follows the mark."""
    d = lab(tmp_path, type_="client", mode="supervised")
    _provided(d, ("svc", "Welcome1"))
    cmd = "curl -d 'user=a&password=Welcome123' -H 'Authorization: Bearer Welcome1xyz' http://10.0.0.5/login"
    _sink(d, redact_secrets=True)(SessionEvent("tool_call", f"Bash: {cmd}", {"input": {"command": cmd}}))
    (rec,) = log_records(d)
    want = "curl -d 'user=a&password=***' -H 'Authorization: Bearer ***' http://10.0.0.5/login"
    assert rec["text"] == f"Bash: {want}" and rec["input"] == str({"command": want})


@pytest.mark.parametrize(("type_", "mode", "gated"), [("lab", "ctf", False), ("client", "supervised", True)])
def test_a_provided_value_inside_the_fragment_that_crosses_the_held_bound_is_scrubbed_whole(tmp_path, monkeypatch,
                                                                                           type_, mode, gated):
    """A held text past its bound has its head written, cut outside every span, so not at a space
    inside a provided value."""
    from magi.coordinator import telemetry as T
    monkeypatch.setattr(T, "HELD_CHARS", 50)
    d = lab(tmp_path, type_=type_, mode=mode)
    spaced = "Quartz" + " 7781!"
    _provided(d, ("ops", spaced))
    head, crossing, tail = "w" * 40 + " x ", f"{spaced} and more", " of the message"
    assert len(head) < 50 < len(head) + len(crossing) and (head + crossing).rfind(" ", 1, 51) == len(head) + 6
    sink = _sink(d, redact_secrets=gated)

    async def turn() -> None:
        for part in (head, crossing, tail):
            sink(SessionEvent("text", part))
    asyncio.run(turn())
    texts = log_texts(d)
    assert len(texts) == 2 and "".join(texts) == (head + crossing + tail).replace(spaced, "***")
    assert not [t for t in texts for s in spaced.split() if s in t]


def test_a_token_across_the_cut_of_a_tool_result_leaves_no_prefix_in_the_log(tmp_path):
    """The pi driver hands a tool result on whole, and the gated log replaces the token in it."""
    from fixtures.pi_driver import PI_SETTLED, amsg, pi_turn

    from magi.coordinator import telemetry as T
    result = "x" * (T.RESULT_CHARS - 5) + " " + _JWT + " tail"
    assert result.index(_JWT) < T.RESULT_CHARS < result.index(_JWT) + len(_JWT)
    events = [{"type": "tool_execution_start", "toolCallId": "c1", "toolName": "mcp__magi__exec", "args": {"command": "id"}},
              {"type": "tool_execution_end", "toolCallId": "c1", "toolName": "mcp__magi__exec", "isError": False,
               "result": {"content": [{"type": "text", "text": result}]}},
              amsg("Done."), {"type": "agent_end", "messages": [], "willRetry": False}, PI_SETTLED]
    _r, seen, _log = pi_turn(tmp_path / "pi", events)
    d = lab(tmp_path / "e", type_="client", mode="supervised")
    sink = _sink(d, redact_secrets=True)
    for e in seen:
        if e.kind == "tool_result":
            sink(e)
    (rec,) = [r for r in log_records(d) if r["kind"] == "tool_result"]
    assert "eyJ" not in rec["text"] and rec["text"] == redact_secret_text(result)[:T.RESULT_CHARS]


@pytest.mark.parametrize(("cmd", "want"), [
    (f"ldapsearch -x -H ldap://10.0.0.5 -D 'cn=admin,dc=corp' -w {_PW} -b dc=corp",
     "ldapsearch -x -H ldap://10.0.0.5 -D 'cn=admin,dc=corp' -w *** -b dc=corp"),
    (f"ldapsearch -x -H ldap://10.0.0.5 -D admin@corp -w{_MYSQL} -b dc=corp",
     "ldapsearch -x -H ldap://10.0.0.5 -D admin@corp -w*** -b dc=corp"),
    (f"ldapmodify -H ldap://10.0.0.5 -D admin@corp -w {_MYSQL} -f add.ldif",
     "ldapmodify -H ldap://10.0.0.5 -D admin@corp -w *** -f add.ldif"),
    (f"ldappasswd -H ldap://10.0.0.5 -D admin@corp -w {_MYSQL} -a {_PW} -s {_WORD} uid=bob",
     "ldappasswd -H ldap://10.0.0.5 -D admin@corp -w *** -a *** -s *** uid=bob"),
    (f"grep -w {_MYSQL} notes.txt", f"grep -w {_MYSQL} notes.txt"),
    ("ldapsearch -x -H ldap://10.0.0.5 -p 389 -b dc=corp -W", "ldapsearch -x -H ldap://10.0.0.5 -p 389 -b dc=corp -W"),
])
def test_a_password_flag_is_read_per_command_the_ldap_clients_w_among_them(cmd, want):
    """`-w` carries a password for the OpenLDAP clients (and `-a`, `-s` for ldappasswd), apart or attached, and is
    a plain flag for other commands; `-W` asks for the password and carries none."""
    assert redact_command(cmd) == want


def test_the_rest_of_a_held_text_is_read_with_the_head_written_before_it_on_a_gated_type(tmp_path, monkeypatch):
    """The head ends at the line break between a key and its value,
    so the value is replaced though its record holds no key."""
    from magi.coordinator import telemetry as T
    monkeypatch.setattr(T, "HELD_CHARS", 50)
    d = lab(tmp_path, type_="client", mode="supervised")
    found = "Hunter2" + "pass!"
    said = "w" * 30 + " the db password:\n" + f"{found} and the rest of the message"
    assert said.rfind("\n", 1, 51) == said.index(found) - 1
    sink = _sink(d, redact_secrets=True)

    async def turn() -> None:
        for at in range(0, len(said), 5):
            sink(SessionEvent("text", said[at:at + 5]))
    asyncio.run(turn())
    texts = log_texts(d)
    assert texts == ["w" * 30 + " the db password:", f"\n{REDACTED_SECRET} and the rest of the message"]


def test_a_password_fields_block_held_past_its_bound_twice_and_more_is_read_with_its_key_to_its_last_line(
        tmp_path, monkeypatch):
    """Each head after the first is read with all that was written before it, the block's key included."""
    from magi.coordinator import telemetry as T
    monkeypatch.setattr(T, "HELD_CHARS", 50)
    d = lab(tmp_path, type_="client", mode="supervised")
    lines = [f"  river{i} stone{i} lamp{i}" for i in range(12)]
    said = "the db config:\npassword: |\n" + "\n".join(lines) + "\nthat is all"
    sink = _sink(d, redact_secrets=True)

    async def turn() -> None:
        for at in range(0, len(said), 5):
            sink(SessionEvent("text", said[at:at + 5]))
    asyncio.run(turn())
    texts = log_texts(d)
    assert len(texts) >= 4
    assert not [t for t in texts for line in lines if line.strip() in t]
    assert "".join(texts) == redact_secret_text(said)


@pytest.mark.parametrize(("cmd", "want"), [
    ("ldapsearch -x -H ldap://10.0.0.5 -D admin@corp -w -xQ7v -b dc=corp",
     "ldapsearch -x -H ldap://10.0.0.5 -D admin@corp -w *** -b dc=corp"),
    ("ldapsearch -w -x -H ldap://10.0.0.5 -D admin@corp -b dc=corp",
     "ldapsearch -w *** -H ldap://10.0.0.5 -D admin@corp -b dc=corp"),
    ("ldappasswd -H ldap://10.0.0.5 -D admin@corp -w '-q9' -a -old7 -s -new8 uid=bob",
     "ldappasswd -H ldap://10.0.0.5 -D admin@corp -w '***' -a *** -s *** uid=bob"),
])
def test_an_ldap_clients_password_that_begins_with_a_dash_is_its_flags_value_in_the_command_and_the_gated_log(
        tmp_path, cmd, want):
    """The OpenLDAP clients' password flags require a value, so the argument after one is the password,
    also one that begins with `-`."""
    assert redact_command(cmd) == want
    d = lab(tmp_path, type_="client", mode="supervised")
    _sink(d, redact_secrets=True)(SessionEvent("tool_call", "mcp__magi__exec", {"input": {"command": cmd}}))
    (rec,) = [r for r in log_records(d) if r["kind"] == "tool_call"]
    assert rec["input"] == str({"command": want})
