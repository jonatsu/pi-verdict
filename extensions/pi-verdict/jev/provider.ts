import type { Model, Provider } from "@earendil-works/pi-ai";
import { streamDecisions } from "./stream.ts";
import { activeTransport, decisionsUrl, TRANSPORT_DEFAULTS, type Transport } from "./transport.ts";

export const PROVIDER_ID = "typesafe";
export const MODEL_ID = "jev-latest";
export const API_ID = "jev-decisions";

/** Input $0.042 per million tokens, output free (research/typesafe-jev-classifiermodel.md). OpenRouter settles the
 *  per-call cost in usage, and TypeSafe's own API omits it. The context ceiling is undocumented upstream; 30k
 *  matches the classifier transcript budget with margin. */
export function jevModel(transport: Transport): Model<typeof API_ID> {
	return {
		id: MODEL_ID,
		name: "Jev (latest, decisions)",
		api: API_ID,
		provider: PROVIDER_ID,
		baseUrl: decisionsUrl(transport),
		reasoning: false,
		input: ["text"],
		cost: { input: 0.042, output: 0, cacheRead: 0, cacheWrite: 0 },
		contextWindow: 30_000,
		maxTokens: 512,
	};
}

export type OpenRouterKeyResolver = () => Promise<string | undefined>;

export function createJevProvider(openRouterKey: OpenRouterKeyResolver | undefined, fetcher: typeof fetch = fetch): Provider {
	// The transport is pinned at creation: env is constant for the process lifetime, so provider metadata, auth and
	// request routing always agree.
	const transport = activeTransport();
	const config = TRANSPORT_DEFAULTS[transport];
	const models = [jevModel(transport)];
	return {
		id: PROVIDER_ID,
		name: config.providerName,
		baseUrl: decisionsUrl(transport),
		auth: {
			// Ambient only, no login of its own: the openrouter transport reuses pi's OpenRouter login or the env
			// fallback, and the typesafe transport reads `TYPESAFE_API_KEY` alone, so neither opens a second channel.
			apiKey: {
				name: config.authName,
				resolve: async () => {
					let key: string | undefined;
					if (config.loginProvider) {
						try {
							key = await openRouterKey?.();
						} catch {
							/* getProviderAuth may reject on auth-store errors; env still applies */
						}
					}
					key ||= process.env[config.keyEnv]?.trim();
					return key ? { auth: { apiKey: key }, source: transport } : undefined;
				},
			},
		},
		getModels: () => models,
		stream: (m, c, o) => streamDecisions(transport, m, c, o, fetcher),
		streamSimple: (m, c, o) => streamDecisions(transport, m, c, o, fetcher),
	};
}
