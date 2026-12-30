import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { eviction } from "./evict.ts";
import { contextStop } from "./stop.ts";

// The MAGI worker's only tools: the harness MCP server named in MAGI_MCP_URL. Every other tool call is refused.
// What the session sends its model is what it holds less what MAGI_EVICT's policy evicts (evict.ts): old tool results
// and, when the policy says so, the reasoning of the model calls behind them; with no policy nothing is evicted.
// MAGI_CONTEXT (stop.ts) stops the turn before a model call at the context line or after a wrap-up turn's count of
// calls; with no policy it stops nothing.
export default function (pi: ExtensionAPI) {
	const url = process.env.MAGI_MCP_URL;
	if (!url) throw new Error("MAGI_MCP_URL is not set");
	// timeout is seconds per MCP request: job_wait/helper_wait block up to the turn deadline (1800 s default).
	pi.registerMcpServer("magi", {
		url,
		exposure: "direct",
		timeout: 1800,
		description: "The MAGI harness tools: the only tools of this session",
	});
	const allow = /^mcp__magi__[a-z0-9_]+$/;
	pi.on("tool_call", (event) => {
		if (allow.test(event.toolName)) return;
		return { block: true, reason: `MAGI workers have only mcp__magi__* tools; refusing ${event.toolName}` };
	});
	const stop = contextStop(process.env.MAGI_CONTEXT);
	if (stop) {
		pi.on("before_agent_start", (event) => {
			stop.agentStart(typeof event.prompt === "string" ? event.prompt : "");
		});
		pi.on("message_end", (event) => {
			stop.modelCall(event.message);
		});
	}
	const evict = eviction(process.env.MAGI_EVICT);
	if (evict || stop) {
		pi.on("context", (event, ctx) => {
			if (stop && stop.beforeCall(ctx)) {
				ctx.abort();
				return undefined;
			}
			if (evict) {
				const messages = evict(event.messages);
				return messages ? { messages } : undefined;
			}
			return undefined;
		});
	}
}
