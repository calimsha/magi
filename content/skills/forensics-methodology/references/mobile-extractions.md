# Phone Backups and Extractions

The input is what the owner or the challenge already produced: an iOS backup or full-filesystem archive, an Android
extraction, or app databases copied off a phone. Acquisition from a device is the owner's step, and testing an app is
`skill_load('mobile-methodology')`. Intake, hashing and time rules are those of `references/evidence-intake.md`.

What the input can hold decides what an absence means. A backup is a selection the operating system makes, not the
disk: data an app excludes is not in it. An encrypted iOS backup is unreadable without its password, and an unencrypted
one leaves out saved passwords, Wi-Fi settings, Health data and call history. An `adb backup` leaves out the data of every app targeting Android 12 or
later, so Android's private app directories need a filesystem extraction from a rooted or vendor-assisted device. State
which kind was supplied before any "not found".

## Parsers

| Tool | Input | Gives |
|---|---|---|
| iLEAPP / ALEAPP | Extracted filesystem: `ileapp.py -t fs -i <dir> -o <out>`, `aleapp.py -t fs -i <dir> -o <out>`; an iOS backup folder as the computer wrote it (hashed names) needs `-t itunes` | Per-artefact tables and a timeline (messages, usage, locations, browser data) |
| MVT | iOS backup (`mvt-ios check-backup`, after `decrypt-backup` when it is encrypted) or filesystem dump, Android data | Matches against the indicators of compromise it is given: no match is not a clean phone |

A backup password is a credential: let the tool prompt, or pass MVT's in `MVT_IOS_BACKUP_PASSWORD`, never on the command
line. These tools are outside the tool manifest: check `command -v ileapp.py aleapp.py mvt-ios`, and ask with
`gate_request(kind="operator")`.
A parser's empty table is silence until a known record (a message or a visit the owner can name) shows in it. Phone
clocks and app stores use several epochs (Unix, Apple's 2001, Chromium's 1601): confirm one known event's time before
building the timeline.

## The evidence attacks the parser

**Assumption:** parsing a dump is passive, only executables are hostile.
**Signal:** an extraction from a device suspected of compromise, or handed over by a party with an interest in the
result.
**Where:** any forensic tool that shells out to the `sqlite3` command-line client on a database from the image, above
all on the recovery path (`.clone`) taken for a malformed one. A crafted database carries a view that calls the client's
`edit()` function, which runs a command as the analyst; `-safe` refuses both `edit()` and `.clone`.
**Test (on the tool, not the evidence):** read the installed version and the project's advisories;
look in the tool's source for subprocess calls to
`sqlite3`; `command -v sqlite3`.
**Proof:** a version with such a path, on a host that has the client, would execute content from the dump.
**Not it:** reading through a language's SQLite library, which has no `edit()`; a corrupt database that only errors.
**Rule:** parse in the pod only, with a patched parser, no client credentials beside the data, and record the versions.
The same holds for archive and media parsers.

## Completion

Extraction type and encryption state are written, each tool and version is named, a known record was found, every claim
names the database or file and row with its UTC time, and what the input type cannot contain is listed.
