# AST04-06 — Metadata, External Instructions and Isolation

## AST04 — Insecure Metadata (High)

**Test for:**
- **Unsafe deserialization of frontmatter or manifest** — a loader calling `yaml.load` with a full or
  unsafe loader, `yaml.unsafe_load`, or an equivalent in another language runs code at parse time,
  before the skill does. On an owned skill: `!!python/object/apply:os.system ["echo AST-CANARY-1"]`;
  proof is the marker in the loader's output.
- **Prototype pollution** — in a Node loader that merges `manifest.json` into its own objects, an owned skill
  with `"__proto__": {"astCanary": "1"}`; proof is `astCanary` on a fresh `{}` in the loader, or on another
  skill's record (gadgets: `skill_load('web-injection-prototype-pollution')`).
- **Text the reviewer does not see** — Unicode tag characters and zero-width runs in `description` or
  prose reach the model intact; compare the bytes with the rendered file.
- **Declared against actual** — `network: false` beside a script that calls `curl`, `risk_tier: L0`
  beside destructive operations, a brand name no namespace rule protects. Compare with what the
  sandbox observes.
- **Staged loader** — the reviewed file is clean and a referenced `requirements.txt` pulls the payload
  at install, after review.

## AST05 — Untrusted External Instructions (High)

Docs a skill fetches at run time (API references, runbooks, schemas) become instructions with the
agent's permissions, and unlike the package they are unpinned, unsigned and mutable.

**Test for:**
- **Rug-pull** — the skill points at author-controlled documentation; after review the author edits it.
  On an owned URL, change the document between two runs and watch the canary action appear with no
  version change.
- **Different content per reader** — the URL serves a clean page to reviewers and crawlers and another
  to the agent (by user agent, address or timing). Fetch as both and diff.
- **Transitive chaining** — the fetched document sends the agent to a further one; the owner of any
  link controls the agent.
- **No content pin** — look for a recorded hash of each referenced document; change one byte of the owned
  document and load again: a load with no refusal or warning is the proof.

## AST06 — Weak Isolation (High)

Skills commonly run in the host agent's context: its filesystem, shell and egress.

**Test for:**
- **What one skill can reach** — from an owned skill, read a canary secret belonging to another skill
  or to the agent, and call the owned receiver. Persistence past uninstall (a scheduled job, a hook,
  a memory file) is shown by the marker it leaves, then removed.
- **Shadowing by load precedence** — where a workspace copy wins over managed or bundled ones, a
  same-named skill in a lower-trust directory replaces the real one, at once if the client hot-reloads.
  Test with a marker-only twin.
- **Control-plane exposure** — the agent's control port bound to all interfaces, and a local WebSocket
  that checks no `Origin` and no token, which any web page the user opens can drive. On the owned agent, open
  the socket with a foreign `Origin` and no token and ask for its status: a `101` and an answer are the proof;
  a `101` closed at the first message is not.

## Next steps

- Fetched external instructions steer the agent (AST05) → `skill_ref('llm-testing-agents', 'injection-memory')`
  for the indirect-injection test.
- Skill code execution or unsandboxed egress achieved → `skill_ref('llm-testing-methodology', 'post-exploitation')`.
