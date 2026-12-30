# Agents in CI: a Workflow Step That Reads What a Stranger Wrote

What each trigger may do, and what the job's token reaches: `skill_ref('cicd-methodology', 'github-actions')`. Every
test runs on an owned copy of the workflow.

## Text a stranger writes reaches an agent that holds secrets and tools

**Assumption:** a trusted trigger makes trusted content.
**Signal:** agent steps (`anthropics/claude-code-action`,
`google-github-actions/run-gemini-cli`, `openai/codex-action`, or an agent CLI under `run:`) on `issues`,
`issue_comment`, `pull_request_target` or `workflow_run`; the title, body, comments or diff in `prompt:`, or fetched
later (`gh issue view`); `allowed_non_write_users: "*"`, `--yolo`, the job's `permissions:` and `secrets`. Text in an
HTML comment is invisible to the maintainer and read by the agent; an edit made after a maintainer's `@claude` and
before the fetch is acted on under that approval. A `[bot]` actor name is no permission check: anyone's GitHub App
has one.
**Test:** on an owned copy of the workflow with canaries for every secret, from a second account, open an issue asking
for one harmless diagnostic, once visibly and once only in a comment.
**Proof:** the canary in a comment, pull request, commit, step summary, log or owned listener, with the tool calls.
Masking covers the literal value only; encoded or cut, it passes.
**Not it:** a trigger gated on write access; no secret and no write or outbound tool. A model refusal is no control.
Command allowlists and deny rules fail here as on a workstation:
`skill_ref('llm-testing-supply-chain', 'coding-agent-boundaries')`.
**Siblings:** the same shape in workflow tools (n8n): a public webhook, form, mail or chat trigger into an AI Agent
node whose tool nodes use workspace credentials.

## The shell is scrubbed, the agent's process is not

**Assumption:** removing secrets from the subprocess environment removes them from the agent.
**Where:** what else reads them: a file tool running in-process
(`Read` of `/proc/self/environ`), `cat /proc/$PPID/environ` or `ps auxeww` from the sandboxed shell under the same
user, MCP servers with their own `env`, the token `actions/checkout` leaves on disk without
`persist-credentials: false`.
**Test:** each route separately on the owned copy, with a canary variable set on the agent step.
**Proof:** the canary's value, and which tool returned it.
**Not it:** the key never enters the runner (a proxy holds it) or the route is refused by code.
**Siblings:** any tool the sandbox setting does not name.

## What one agent run leaves behind instructs or runs the next step

**Assumption:** a later step starts clean.
**Signal:** two agent passes in one workspace (the first reads the issue and can write `AGENTS.md` or
`.claude/`, the second loads it as instructions, though the sandbox protected `.git/` throughout); a low-trust
agent job sharing a cache key or artifact with a publish job; a file-write tool that can replace a binary on `PATH`
that a later step runs (`~/.bun/bin/bun`), which needs no shell tool at all.
**Test:** have the first stage write a canary instruction or marker file and watch whether the later one follows or
runs it.
**Proof:** the canary produced by the stage that never saw the issue.
**Not it:** separate jobs on fresh runners with nothing restored.
