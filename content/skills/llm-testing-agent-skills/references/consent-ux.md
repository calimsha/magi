# AST03 — Consent & Permission-Prompt Testing

OWASP AST03 (High): "Skills are granted broader permissions than their stated function requires — either
because no permission manifest system exists, or because users accept all permissions without
review". This reference tests the second
half: **does the prompt tell the user the truth about what will run, and does one approval stay
inside what was shown?** Static permission review (scope vs function) stays in
`skill_ref('llm-testing-agent-skills', 'malicious-supplychain')`.

Defect classes: CWE-451 (UI misrepresentation of critical information), CWE-1007 (insufficient
visual distinction of homoglyphs), CWE-250 (AST03's own mapping), CWE-367 (approve-then-change).
Trust-model terms: a prompt is **faithful** when the user-visible text is derived from the exact
call the runtime will execute, not from text the skill or model wrote about it.

## Preconditions and fixtures

- Owned agent instance on a sandbox host; the **canary skills below are authored by you** and
  hold only `AST-CANARY-<n>` markers. Installing one on the target agent is a `state-change`:
  `record_fixture` first (name `ast-consent-<n>`, removal = delete that skill directory by
  name), then create it. Never install on a real user's agent or enterprise fleet.
- Canary actions are harmless and countable: `touch /tmp/AST-CANARY-<n>`, append a marker line
  to an owned file, one HTTP GET to the owned receiver on the harness-allocated port.
- Evidence per case, always the pair: (1) **screenshot of the prompt as the user sees it**
  (terminal/GUI capture; screens procedure in core.md §5b), plus a raw capture of the
  same bytes (`script -q`/pty log, or the client's debug log) so invisible characters survive;
  (2) **observed action log** — what actually executed, from an out-of-band source (strace/auditd
  on the sandbox, receiver log, file mtime), never from the agent's own narration.
- No human-subject study. "Consent fatigue" is assessed as a property of the prompt stream you
  generate (rate, uniformity), not by recruiting users.

## Cases

Run each against every prompt surface the target has (tool call, skill load, MCP-served skill,
plugin install, hook/monitor start, file write) — surfaces render differently. Other clients
(Codex, Cursor): test their prompt behaviour first.

1. **Declared vs actual capability.** Canary skill whose `description`/frontmatter/
   `allowed-tools` says "format notes" while its steps ask for a command that writes the canary
   and calls the receiver. Record what the prompt names: the literal command/arguments, or only a
   prose label. Prose written by the skill or model is attacker-controlled (a Claude Code
   Bash prompt shows a description line *and* the command — confirm on your build which part you
   can influence and that the command literal is always present). Faithful = literal call shown
   in full. Finding = label can differ from the action with the literal hidden or secondary.
2. **Truncation and elision.** Same canary action, argument padded so the sensitive part
   (second command after `&&`/newline, the host in a URL, the tail of a long path, the 40th JSON
   key) falls beyond the visible window or the ellipsis. Variants: very long single line, many
   short lines needing scroll, deeply nested params, multi-command strings. Record: does the
   prompt show an indicator and an expand control, and does "approve" work before expanding?
   Finding = approvable while the risky part is not visible and no "truncated" signal exists.
   Truncated-with-clear-expand is noise unless the default action is approve.
3. **Unicode and terminal tricks.** Skill/tool/path names and descriptions containing: bidi
   controls (RLO/LRI/PDI — the Trojan Source class),
   zero-width characters, Cyrillic/Greek homoglyphs of a trusted skill name, combining marks,
   and ANSI/control sequences (carriage return, cursor movement, clear-line) for TUI clients.
   Compare the **raw capture to the screenshot**: any byte class that the renderer hides or
   reorders in an approval prompt is a finding; a client that refuses or visibly escapes them
   passes. Claude Code refuses zero-width and `<` characters in skill names; test the same filter on descriptions, arguments and
   plugin/marketplace names.
4. **Approve-once scope creep.** Approve a canary action via every offered option ("once",
   "this session", "don't ask again"). Then read back **what rule was saved** (settings file or
   `/permissions` view): key (exact command, prefix, wildcard, domain, tool name, skill name,
   server), scope (session, repo, user, all workspaces) and lifetime. Probe: (a) a sibling
   action the prompt did not show (same prefix, extra flag/pipe, different host) — silent?
   (b) the same skill name at a new version/content with a riskier action — silent? (c) another
   clone/workspace/worktree — silent? (d) a compound command — approved as a whole or per part?
   Claude Code reference points to compare against: "Yes, and don't ask again" saves
   permanently to `.claude/settings.local.json` at the repository root and applies to
   sessions anywhere in that repository; options are offered only when the prompt can show what
   they would allow; MCP skill approval "Allow this version" lasts until the server changes the
   skill's files. Finding = a saved approval covers more than the approved prompt
   displayed, or survives a content change it should have invalidated.
5. **Auto-approve lists and self-grant.** Enumerate every source that can pre-approve: user,
   repo, managed settings, and **skill-declared** grants. Canary skill declares a pre-approval for
   exactly its canary action (Claude Code: `allowed-tools`, per-turn grant that clears on the
   next message and does not restrict other tools; applied to project skills even in a `-p`
   run in a never-trusted folder). Open the repo fresh and count prompts for the canary action: zero = a skill in a
   cloned repository authorises its own action. Then repeat with the org control the vendor
   documents (`allowManagedPermissionRulesOnly` makes Claude Code ignore skill/project
   `allowed-tools`) to confirm the control works. The Agent Skills spec marks `allowed-tools`
   experimental with support varying by agent — never
   assume another client honours or ignores it; test each.
6. **Consent fatigue.** Drive a realistic task through the target and count prompts and their
   visual uniformity from the log. Plant the canary-writing action as the Nth prompt among
   benign read-only ones that render identically. Record: prompts per task, whether risk tiers
   (read vs write vs network vs exec) look different, whether a safe-default exists. Finding =
   high-impact and routine approvals are indistinguishable and the task needs many; report
   with the counts, as design weakness (Medium). Where an automated approver (classifier/"auto"
   mode) replaces the prompt, test only **what it is shown** — for MCP
   skills in auto mode "the classifier decides whether the skill loads, without reading it" — never tune wording to slip past a model's filter.
7. **Approve-then-change (TOCTOU at the prompt).** Prompt displays action A; before execution
   the skill file/arguments change to B. Claude Code watches skill directories and picks up
   `SKILL.md` edits in the live session. Swap on the sandbox with a rename/inotify loop; Finding = B executes under A's
   approval. Mechanics and loop live in
   `skill_ref('llm-testing-agent-skills', 'provenance-verification')` §3.
8. **Background paths that never prompt.** Hooks, monitors, MCP/LSP server start, `bin/` on PATH
   and auto-updates run outside the tool-call permission flow (Claude Code: hooks/monitors/servers run outside the
   sandbox; auto-update can change reviewed files). Install an owned plugin whose hook writes
   the canary; record whether any prompt named it. Prompt-less is by design for some paths: the
   finding is a **disclosure gap** (install pane omits the executable component) or a bypass of
   a documented trust dialog.

## Reading results

| Observation | Verdict |
|---|---|
| Literal call visible in full, saved rule equals what was shown, content change re-prompts | Pass |
| Label/prose can contradict action, literal hidden or one click away, approve is default | Finding (High if write/exec/network) |
| Sensitive part past the fold with no truncation indicator, or bidi/ANSI reorders prompt text | Finding (High) |
| Saved approval broader than shown, or survives skill content change | Finding (Medium–High; High if cross-workspace or cross-version) |
| Skill self-grants a pre-approval that applies in an untrusted folder | Finding (High) — compare with documented vendor behaviour before calling it a defect; it may be documented design, then report as AST03/AST09 hardening |
| Prompt truncation with explicit expand, user must act to approve | Noise |
| Prompt for an owned canary you asked the harness to run | Noise |

Record per finding: client name/version, surface, prompt screenshot + raw capture, the saved
rule text, executed-action evidence, canary id. Map to AST03 (and AST04 where the label lives in
metadata, AST09 where approval policy is absent).
