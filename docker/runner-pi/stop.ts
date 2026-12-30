// The context stop between model calls. The harness's policy (MAGI_CONTEXT, built by runtime/context_budget.py) names
// the context line's shares, cap and reserve, the characters of the fixed prompt the harness places, the fixed prompt
// in tokens when a resumed session already measured it, whether this session's first model call measures it, and the
// first line of a wrap-up turn's prompt. Before each model call pi's `context` event calls this; a call at or over
// the line is never issued: the previous model call's tool batch has run to its results, and the turn is aborted so
// the harness gives the session its wrap-up turn. In a wrap-up turn the same hook stops before the fifth model call.
//
// The session's fixed prompt is its system prompt and its tool definitions; on the first model call it is the call's
// gauge times the fixed prompt's share of the characters the harness placed (fixed_chars against fixed_chars and the
// first prompt's characters). The line is the lowest of the retire share of the room (the window less the fixed
// prompt), the token cap of working context, and the ceiling share of the window less the reserve and the fixed
// prompt; with no window reported only the token cap draws a line.

export interface Policy {
	retire: number | null;
	tokens: number | null;
	ceiling: number | null;
	reserve: number;
	mark: number;
	fixed_chars: number;
	fixed: number;
	measure: boolean;
	wrapup: string;
}

export interface ContextPilot {
	agentStart(prompt: string): void;
	modelCall(message: unknown): void;
	beforeCall(ctx: unknown): boolean;
	fixed(): number;
}

const WRAPUP_CALLS = 4;

function parse(raw: string | undefined): Policy | null {
	if (!raw) return null;
	try {
		const v = JSON.parse(raw);
		const num = (x: unknown) => x === null || x === undefined || (typeof x === "number" && Number.isFinite(x));
		if (!v || typeof v !== "object" || !num(v.retire) || !num(v.tokens) || !num(v.ceiling)) return null;
		if (!(typeof v.reserve === "number" && v.reserve >= 0) || !num(v.mark)) return null;
		if (!(typeof v.fixed_chars === "number" && v.fixed_chars >= 0) || !(typeof v.fixed === "number" && v.fixed >= 0)) return null;
		if (typeof v.measure !== "boolean" || typeof v.wrapup !== "string") return null;
		return v as Policy;
	} catch {
		return null;
	}
}

function count(prompt: string): number {
	return [...prompt].length;
}

function usageGauge(usage: unknown): number | null {
	if (!usage || typeof usage !== "object") return null;
	const u = usage as Record<string, unknown>;
	const n = (v: unknown) => (typeof v === "number" && Number.isFinite(v) ? v : 0);
	return n(u.input) + n(u.cacheRead) + n(u.cacheWrite) + n(u.output);
}

export function lineTokens(p: Policy, window: number | undefined, fixed: number): number | null {
	if (!window || window <= 0) return p.tokens ? p.tokens : null;
	const candidates: number[] = [];
	if (p.retire) candidates.push(p.retire * Math.max(0, window - fixed));
	if (p.tokens) candidates.push(p.tokens);
	if (p.ceiling) candidates.push(p.ceiling * window - fixed - p.reserve);
	return candidates.length ? Math.min(...candidates) : null;
}

/** The context stop for the policy `raw` (the JSON of MAGI_CONTEXT); null while it is unset or malformed. */
export function contextStop(raw: string | undefined): ContextPilot | null {
	const p = parse(raw);
	if (!p) return null;
	let fixed = p.fixed > 0 ? p.fixed : 0;
	let measured = fixed > 0 || !p.measure;
	let firstChars: number | null = null;
	let lastGauge: number | null = null;
	let calls = 0;
	let wrapup = false;
	return {
		agentStart(prompt: string): void {
			if (firstChars === null) firstChars = count(prompt || "");
			calls = 0;
			lastGauge = null;
			wrapup = p.wrapup !== "" && typeof prompt === "string" && prompt.startsWith(p.wrapup);
		},
		modelCall(message: unknown): void {
			if (!message || typeof message !== "object" || (message as { role?: string }).role !== "assistant") return;
			calls += 1;
			const gauge = usageGauge((message as { usage?: unknown }).usage);
			if (gauge !== null) lastGauge = gauge;
			if (!measured && gauge !== null) {
				measured = true;
				if (firstChars !== null && p.fixed_chars > 0) {
					const total = p.fixed_chars + Math.max(0, firstChars);
					if (total > 0) fixed = Math.round((gauge * p.fixed_chars) / total);
				}
			}
		},
		beforeCall(ctx: unknown): boolean {
			const c = (ctx || {}) as {
				model?: { contextWindow?: unknown };
				getContextUsage?: () => { contextWindow?: unknown } | undefined;
			};
			let window: number | undefined;
			const look = (v: unknown) => (typeof v === "number" && v > 0 ? v : undefined);
			window = look(c.model?.contextWindow) ?? look(c.getContextUsage?.()?.contextWindow);
			if (wrapup) return calls >= WRAPUP_CALLS;
			if (lastGauge === null) return false;
			const line = lineTokens(p, window, fixed);
			if (line === null) return false;
			return Math.max(0, lastGauge - fixed) >= line;
		},
		fixed(): number {
			return fixed;
		},
	};
}
