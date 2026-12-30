// The eviction of old tool results from what a session sends its model. pi's `context` event hands magi.ts the
// conversation before each model call, and `eviction` gives the function that says what is sent in its place. The
// session file keeps every result.
//
// The policy is the harness's (MAGI_EVICT, built by runtime/context_budget.py): how many results stay whole, how often
// the boundary behind them moves, which tools' results are read again and how, the line that stands for one, and
// whether the model's own reasoning behind the boundary is dropped, and how the skill material blocks attached to a
// result are found and worded. This file names no tool and words no line of its own.
//
// Skill material a steer attaches to a result is bounded by its own length, and behind the boundary each block gives
// way to the line of the call that reads it again: the text around it stays, the steer's guidance and an image
// included.
//
// Behind the boundary are the tool results that precede the first one kept whole, and the assistant messages that
// precede the last of those results. Under `thinking`, such an assistant message is sent without its thinking parts,
// each dropped whole; its text and tool calls are sent as they are. One that would send nothing else (no tool call, no
// text but blanks) keeps its thinking, so no assistant message is emptied out of the conversation.
//
// Two things hold, so that between two moves of the boundary a session sends the prefix its provider has cached. The
// boundary is a function of the message list alone: it moves when the count of completed model calls reaches a
// multiple of `every`, and never back while the list only grows. What is sent for a message behind it is a function of
// that message alone: it reads the same on every later request, in this process or after a resume.

const MAGI_TOOL = "mcp__magi__"; // how pi names a tool of the `magi` MCP server

type Kind = "job" | "call";

interface Policy {
	keep: number; // the last tool results that stay whole
	every: number; // completed model calls between two moves of the boundary
	reread: Record<string, Kind>; // tool → how its result is read again; a tool it does not name is never evicted
	hold: string[]; // a result whose text starts with one of these stays whole
	head: RegExp; // what a job's result starts with; group 1 where its files lie, group 2 the job id
	lines: Record<Kind, string>; // what stands for an evicted result; {head}, {job}, {tool} and {chars} are filled in
	skill?: Skill; // the skill material blocks of a result are shortened behind the boundary; absent: they are not
	thinking: boolean; // the thinking parts of the assistant messages behind the boundary are dropped
}

/** How a result's skill material blocks are found and what stands for one. */
interface Skill {
	open: RegExp; // a block's opening line, at the start of a line; flags g, m; group 1 the body's length in UTF-16 code units, group 2 the call
	close: string; // what follows a block's body
	line: string; // what stands for a block; {call} and {chars} are filled in
}

interface Message {
	role?: string;
	stopReason?: string;
	toolName?: string;
	isError?: boolean;
	content?: unknown;
}

/**
 * What the `context` event applies under the policy `raw` (the JSON of MAGI_EVICT): a function from the conversation
 * to the one to send, null when it evicts nothing of it. Null itself when `raw` is unset or malformed, or when either
 * of its two numbers is not a positive integer: the session evicts nothing.
 */
export function eviction(raw: string | undefined): (<M extends Message>(messages: readonly M[]) => M[] | null) | null {
	const policy = parse(raw);
	return policy && ((messages) => evict(messages, policy));
}

function parse(raw: string | undefined): Policy | null {
	if (!raw) return null;
	try {
		const v = JSON.parse(raw);
		const text = (s: unknown) => typeof s === "string";
		const counted = Number.isInteger(v.keep) && v.keep > 0 && Number.isInteger(v.every) && v.every > 0;
		const worded = text(v.head) && text(v.lines?.job) && text(v.lines?.call) && Array.isArray(v.hold) && v.hold.every(text);
		if (!counted || !worded || !v.reread || typeof v.reread !== "object") return null;
		const skill = v.skill;
		if (skill !== undefined && !(text(skill?.open) && text(skill?.close) && text(skill?.line))) return null;
		return {
			keep: v.keep,
			every: v.every,
			reread: v.reread,
			hold: v.hold,
			head: new RegExp(v.head),
			lines: v.lines,
			skill: skill && { open: new RegExp(skill.open, "gm"), close: skill.close, line: skill.line },
			thinking: v.thinking === true,
		};
	} catch {
		return null;
	}
}

/**
 * `messages` with each evictable tool result behind the boundary replaced by its line and, under `thinking`, each
 * assistant message behind it without its thinking parts; null when nothing is.
 */
function evict<M extends Message>(messages: readonly M[], p: Policy): M[] | null {
	const boundary = edge(messages, p);
	if (boundary <= 0) return null;
	let seen = 0;
	let changed = false;
	const out = messages.map((m) => {
		if (seen >= boundary) return m;
		let sent = m;
		if (m.role === "toolResult") {
			seen++;
			sent = replaced(m, p);
		} else if (m.role === "assistant" && p.thinking) sent = unthought(m);
		changed ||= sent !== m;
		return sent;
	});
	return changed ? out : null;
}

/** How many tool results are behind the boundary: those that precede the model call closing the last full step, less
 * the last `keep`. */
function edge(messages: readonly Message[], p: Policy): number {
	let calls = 0;
	let results = 0;
	let closed = 0;
	for (const m of messages) {
		if (m.role === "toolResult") results++;
		// an assistant message whose call failed or was cut is no completed model call
		else if (m.role === "assistant" && m.stopReason !== "error" && m.stopReason !== "aborted") {
			if (++calls % p.every === 0) closed = results;
		}
	}
	return closed - p.keep;
}

/**
 * Tool result `m` with its line in place of its content. Where it stays whole, its skill material blocks are shortened
 * (`shortened`), whatever the result: a steer's own text, an error, an image stay. `m` itself when nothing of it is
 * replaced.
 */
function replaced<M extends Message>(m: M, p: Policy): M {
	if (typeof m.toolName !== "string" || !m.toolName.startsWith(MAGI_TOOL)) return m;
	const line = reference(m, m.toolName.slice(MAGI_TOOL.length), p);
	const content = line !== null ? [{ type: "text", text: line }] : p.skill ? shortened(m.content, p.skill) : m.content;
	return content === m.content ? m : { ...m, content };
}

/**
 * Assistant message `m` without its thinking parts; `m` itself when it has none, or when what is left would send the
 * provider nothing: no tool call and no text but blanks.
 */
function unthought<M extends Message>(m: M): M {
	if (!Array.isArray(m.content)) return m;
	const rest = m.content.filter((part) => part?.type !== "thinking");
	const sends = rest.some((part) => part?.type !== "text" || (typeof part.text === "string" && part.text.trim() !== ""));
	return rest.length === m.content.length || !sends ? m : { ...m, content: rest };
}

/**
 * The line that stands for `m`, a result of MAGI's `tool`; null when `m` stays whole: its tool's result is not read
 * again, it is an error or not plain text, it starts with what the policy holds, a job's result names no job, or the
 * line is no shorter than the text.
 */
function reference(m: Message, tool: string, p: Policy): string | null {
	const kind = Object.hasOwn(p.reread, tool) ? p.reread[tool] : undefined;
	const text = m.isError ? null : plain(m.content);
	if (!kind || text === null || p.hold.some((mark) => text.startsWith(mark))) return null;
	const fill: Record<string, string> = { tool, chars: String(text.length) };
	if (kind === "job") {
		const head = p.head.exec(text);
		if (!head?.[2]) return null;
		fill.head = head[0].replace("\n", " ");
		fill.at = head[1] ?? "";
		fill.job = head[2];
	}
	const line = (p.lines[kind] ?? "").replace(/\{(\w+)\}/g, (all: string, name: string) => fill[name] ?? all);
	return line && line.length < text.length ? line : null;
}

/** The text of a result made of text blocks only; null for any other content. */
function plain(content: unknown): string | null {
	if (!Array.isArray(content) || !content.length) return null;
	const parts: string[] = [];
	for (const block of content) {
		if (block?.type !== "text" || typeof block.text !== "string") return null;
		parts.push(block.text);
	}
	return parts.join("\n");
}

/**
 * `content` with each skill material block of its text blocks replaced by its line, where the line is shorter than the
 * block; every other block (an image, text with no block) as it is. `content` itself when nothing of it is replaced.
 */
function shortened(content: unknown, s: Skill): unknown {
	if (!Array.isArray(content)) return content;
	let changed = false;
	const out = content.map((block) => {
		if (block?.type !== "text" || typeof block.text !== "string") return block;
		const text = squeeze(block.text, s);
		if (text === block.text) return block;
		changed = true;
		return { ...block, text };
	});
	return changed ? out : content;
}

/**
 * `text` with each of its skill material blocks replaced by its line, where the line is shorter. A block opens at the
 * start of a line as `s.open` says, holds as many UTF-16 code units as its opening line gives and ends with `s.close`;
 * anything else that looks like an opening line is no block.
 */
function squeeze(text: string, s: Skill): string {
	let sent = "";
	let at = 0;
	s.open.lastIndex = 0;
	for (let m = s.open.exec(text); m; m = s.open.exec(text)) {
		const size = Number(m[1]);
		const bodyEnd = m.index + m[0].length + size;
		const end = bodyEnd + s.close.length;
		if (!Number.isSafeInteger(size) || end > text.length || !text.startsWith(s.close, bodyEnd)) continue;
		const line = s.line.replace(/\{(\w+)\}/g, (all: string, name: string) => (name === "call" ? m![2] : name === "chars" ? m![1] : all));
		sent += text.slice(at, m.index) + (line.length < end - m.index ? line : text.slice(m.index, end));
		at = end;
		s.open.lastIndex = end;
	}
	return sent + text.slice(at);
}
