---
status: accepted
---

# Credentials are references, never values

The ledger's log is only ever added to. It is shown raw, exported and archived. A secret written into it could not be
taken out again.

## Decision

A credential enters the ledger as a reference: a file under `evidence/` or `loot/` in the pod, or an opaque `ref:` id.
Admission checks the form of the reference on every engagement. The value stays in a file. The operator's are files of
the engagement directory that `engagement.yaml` names, and they are copied into the pod. A worker is told to write
what it recovers to an evidence file.

Where the target owner's file sets `secret_gate`, as a client's and a program's do, a *secret detector* reads the text
of every event as well. It refuses a text that looks like a key, a token or a hash. Identifiers and the names of known
targets are left out.

## Considered options

- Values in the ledger, hidden when shown: every reader would have to hide them, on the word of a detector that can
  miss.
- Values encrypted in the ledger: one more copy of each, a key to keep, and a decryption in every reader.
- References, with the values in files: chosen.

## Consequences

The form of the reference is the guarantee. The detector is a second layer and works by likelihood: a short password
passes it.

A tool can use only a credential whose reference is a file. MAGI cannot resolve a `ref:` id.

Credential values are looked for once more when a document or an evidence file ships. `docs/security.md` tells what is
compared there and what can be missed.
