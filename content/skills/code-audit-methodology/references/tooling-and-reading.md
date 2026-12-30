
# Code Audit Tooling & Reading Source

Scope/ROE and severity caveats: see `code-audit-methodology`.

Language-specific analyser notes live in each `code-audit-languages` reference.

## Tooling

Base-image tools include `semgrep`, `gitleaks`, `trufflehog`, `rg`, `jadx` and `radare2`.
`codeql` and its query packs, `bandit` and `pip-audit` are operator-provisioned (a code audit installs
`codeql` and `pip-audit` at Pod up): check `command -v codeql`, `command -v bandit` and `command -v pip-audit`.
If missing, hand back the exact prerequisite; workers do not install tools (core.md §5).
Continue applicable `semgrep` plus manual review, explicitly marking unavailable
taint/dependency coverage. Other optional tools in language references need the same
availability check. Tree-walking analyses run as `job_start` jobs.

Exegol's `brakeman` and `ghidra` names are interactive zsh aliases, not exec/job
executables. For Rails analysis use
`/usr/local/rvm/gems/ruby-3.2.2@brakeman/wrappers/ruby /usr/local/rvm/gems/ruby-3.2.2@brakeman/bin/brakeman`.
For Ghidra run `/opt/tools/ghidra/ghidraRun` in a GUI session, or
`/opt/tools/ghidra/support/analyzeHeadless` for a headless job; the launcher selects its own
JDK (the image's Ghidra 12.1.4 needs JDK 21; see `application.java.min` in
`/opt/tools/ghidra/Ghidra/application.properties`), so do not force `JAVA_HOME`.
Check these paths in the assigned pod; if missing, hand back the exact prerequisite.

Reading source: grep first (`grep -n`, `grep -o` with bounded context), then page with
`read_file` following its continue marker. A minified bundle or one-line file is never
read as-is: reformat it into a new file first (`jq` for JSON, `tidy` for HTML,
operator-provisioned `prettier` for JS/CSS after `command -v prettier`), then read the result in pages.

For a JS/TS tree, run the eval-shape sweep before grepping a bundle: `semgrep` rules or `rg`
over `eval(`, `new Function(`, string arguments to `setTimeout`/`setInterval`, `document.write(`,
`innerHTML` and `postMessage` without an origin check. Sweep dynamic-code and known-vulnerable
front-end libraries from the lockfile with `npm audit` (installed with the Node toolchain) or the
language reference's optional tools; record which layer ran and which was unavailable. When a bundle
is minified, use its `.js.map` source map when published, or beautify it with operator-provisioned
`prettier` first, and grep the readable copy — never the one-line original.

For gRPC, `grpcurl` and the pinned `grpc-python` venv (`/opt/my-resources/venvs/grpc/bin/python`) are
operator-provisioned; check `command -v grpcurl` and `test -x /opt/my-resources/venvs/grpc/bin/python`
before planning around them. Workers never `pip install`. Usage: `references/entrypoints-rpc-realtime.md`.
For Swift, Objective-C and Dart sources the analysers are thin (no CodeQL on Linux, semgrep after a
calibration): `skill_ref('code-audit-languages', 'mobile-native-source')` says what to claim.
