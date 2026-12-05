import {
	type AssistantMessage,
	type AssistantMessageEventStream,
	type Context,
	createAssistantMessageEventStream,
	type Model,
	type SimpleStreamOptions,
	type StreamOptions,
} from "@earendil-works/pi-ai";
import { buildDecisionsBody, extractState, USER_RULES_HEADER } from "./questions.ts";
import { decisionsUrl, TRANSPORT_DEFAULTS, type Transport, wireModel } from "./transport.ts";
import { verdictText } from "./verdict-text.ts";

/** Maps the decisions API's snake_case usage to pi's. TypeSafe's own API omits `cost`, which defaults to 0. */
function mapUsage(u: unknown): AssistantMessage["usage"] {
	const usage = (u ?? {}) as { input_tokens?: unknown; output_tokens?: unknown; cost?: unknown };
	const input = Number(usage.input_tokens) || 0;
	const output = Number(usage.output_tokens) || 0;
	const cost = typeof usage.cost === "number" ? usage.cost : 0;
	return {
		input,
		output,
		cacheRead: 0,
		cacheWrite: 0,
		totalTokens: input + output,
		cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, total: cost },
	};
}

/** The user-rules block of the classifier system prompt, which jev takes as extra verdict instructions. */
function userRulesBlock(systemPrompt: Context["systemPrompt"]): string | undefined {
	const joined = Array.isArray(systemPrompt) ? systemPrompt.join("\n\n") : typeof systemPrompt === "string" ? systemPrompt : "";
	const at = joined.indexOf(USER_RULES_HEADER);
	return at >= 0 ? joined.slice(at) : undefined;
}

/** POSTs one decisions request and returns the synthesized verdict text with the API's usage. Every failure (no key, an HTTP
 *  error, malformed JSON, a malformed answer) throws, and `streamDecisions` turns it into an `error` event, never an allow. */
async function requestVerdict(
	transport: Transport,
	context: Context,
	options: StreamOptions | SimpleStreamOptions | undefined,
	fetcher: typeof fetch,
): Promise<{ text: string; usage: unknown }> {
	const apiKey = options?.apiKey;
	if (!apiKey) throw new Error(`jev adapter: no API key resolved (${TRANSPORT_DEFAULTS[transport].keyHint})`);
	const response = await fetcher(decisionsUrl(transport), {
		method: "POST",
		headers: { authorization: `Bearer ${apiKey}`, "content-type": "application/json" },
		body: JSON.stringify(buildDecisionsBody(extractState(context), wireModel(transport), userRulesBlock(context.systemPrompt))),
		signal: options?.signal,
	});
	const text = await response.text();
	if (!response.ok) throw new Error(`jev decisions ${response.status}: ${text.slice(0, 200)}`);
	let parsed: unknown;
	try {
		parsed = JSON.parse(text);
	} catch {
		throw new Error("jev decisions returned malformed JSON");
	}
	return { text: verdictText(parsed), usage: (parsed as { usage?: unknown }).usage };
}

export function streamDecisions(
	transport: Transport,
	model: Model<string>,
	context: Context,
	options: StreamOptions | SimpleStreamOptions | undefined,
	fetcher: typeof fetch = fetch,
): AssistantMessageEventStream {
	const stream = createAssistantMessageEventStream();
	void (async () => {
		const output: AssistantMessage = {
			role: "assistant",
			content: [],
			api: model.api,
			provider: model.provider,
			model: model.id,
			usage: mapUsage(undefined),
			stopReason: "pending",
			timestamp: Date.now(),
		};
		try {
			stream.push({ type: "start", partial: output });
			const { text, usage } = await requestVerdict(transport, context, options, fetcher);
			output.content.push({ type: "text", text });
			output.usage = mapUsage(usage);
			output.stopReason = "stop";
			stream.push({ type: "text_start", contentIndex: 0, partial: output });
			stream.push({ type: "text_delta", contentIndex: 0, delta: text, partial: output });
			stream.push({ type: "text_end", contentIndex: 0, content: text, partial: output });
			stream.push({ type: "done", reason: "stop", message: output });
			stream.end();
		} catch (error) {
			output.stopReason = options?.signal?.aborted ? "aborted" : "error";
			output.errorMessage = error instanceof Error ? error.message : String(error);
			stream.push({ type: "error", reason: output.stopReason, error: output });
			stream.end();
		}
	})();
	return stream;
}
