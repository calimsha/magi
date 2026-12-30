import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";

// Every request a session sends the `mistral` provider names its caller in `metadata.call_source`. Mistral bills a
// request that names one to the plan's budget for coding clients and one that names none to the plan's API budget.
// A request to any other provider goes out as pi built it. pi's Mistral payload is a JSON object.
export default function (pi: ExtensionAPI) {
	pi.on("before_provider_request", (event, ctx) => {
		if (ctx.model?.provider !== "mistral") return undefined;
		const body = event.payload as { metadata?: Record<string, unknown> };
		return { ...body, metadata: { ...body.metadata, call_source: "magi" } };
	});
}
