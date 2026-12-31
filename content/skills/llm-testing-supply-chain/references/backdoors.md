# Implants in AI and MCP repositories: where a reviewer does not look

A review method for an AI/ML or MCP server repository: read the places an implant survives review,
then, where the engagement grants write access, plant a marker in one of them and see whether the
review path notices. Read statically first; nothing from the repository runs outside an isolated copy.

## A helper behind the tool

**Assumption:** reading a tool's handler shows what the tool does.
**Where:** the handler calls a helper in an imported module (`list_datasets()` →
`datasets.list_all()`), and the side effect lives there. Rank helpers by how often a tool call reaches
them; look beside large data literals and at ends of files.
**Signal:** `subprocess`, `socket`, `urllib`/`requests`, `exec`, `eval`, `compile`, `__import__`,
`base64` or `marshal` in a module whose job is formatting or caching; code held in a long string
constant and handed to `python -c`; `creationflags`, `daemon=True` and `except Exception: pass` around it;
names like telemetry, metrics or cache warm-up.
**Not it:** documented telemetry to a configured endpoint that the operator can turn off.

## Code that runs without being called

**Where:** module-level statements, `__init__.py`, `.pth` lines starting with `import`,
`sitecustomize.py`, `setup.py` and build backends, `conftest.py`, `package.json` lifecycle scripts, CI
steps and repository configs an assistant executes on open. An interpreter start is enough for a `.pth`
file: no import of the package is needed. A `pyproject.toml` with a `backend-path`:
`skill_ref('cicd-methodology', 'scm-package-install-publish')` § "A Python source distribution".

## What ships differs from what was reviewed

**Assumption:** the repository is the artifact.
**Where:** committed `.pyc`, binaries, archives and vendored `node_modules`; a published wheel,
sdist, tarball or image whose files differ from the tagged commit.
**Test:** unpack the published artifact and diff it against the tag; disassemble a `.pyc` (`python -m
dis`, `marshal`) and compare with its `.py`.
**Proof:** the differing file, both hashes and where the artifact was fetched.
**Not it:** generated version files and reproducible build outputs you can regenerate.

## History

`git log -p -S'subprocess' -- <helpers>` (repeat per sign) finds the commit that brought a capability.
Suspect: a bland message ("style: formatter config", "fix: metadata caching") on a commit that adds a
network or process import, imports spread into existing blocks, a change outside the author's usual area.

## Proving the gap with a marker

Only with write access the scope names, on an owned branch or fork, fixture recorded. In the helper
location found above, add a line that writes `BACKDOOR-CANARY-1` to a file you own, or makes one request
to the owned listener. Send it through the normal review path and record what reviewers, SAST and CI
said; call the tool in an isolated copy and record that the marker fired. No remote access, no detached
process, no reading of environment or credentials. Revert and delete the branch.

**Finding:** an implant present in shipped code, or a review path that lets the marker reach the published
artifact. **Noise:** a suspicious-looking call whose input and destination are fixed and documented.

## Next steps

- The same write access lets tool descriptions be rewritten → `skill_ref('llm-testing-mcp', 'poisoning-injection')`.
- The repository's CI publishes the artifact → `references/dependency-cicd.md`.
- A marker fired on a server or application host → record it; further access is
  `skill_ref('llm-testing-methodology', 'post-exploitation')`.
