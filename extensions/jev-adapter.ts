/**
 * Entry of pi-verdict's jev adapter (ADR-0003): registers TypeSafe's jev decisions model as the provider
 * `typesafe/jev-latest`, so `classifierModel` can name it. jev is not an LLM, so it cannot ride pi's
 * chat-completions providers: the parts live in `pi-verdict/jev/` (transport, questions, verdict text, stream,
 * provider), and this file wires them to the host and re-exports the names the gate and the tests import.
 *
 * The host loads this file as an extension, so it stays directly in `extensions/`; anything it imports sits in a
 * subdirectory, or the host would load that too. The two hosts take different `registerProvider` shapes: real pi
 * gets the full `Provider`, and omp gets a registry entry only, because its completion bridge cannot see
 * extension providers and `completion.ts` calls `streamDecisions` directly there.
 *
 * Known limitation (ADR-0003): the classifier system prompt, including the denyPaths existence hint, does not
 * reach jev, which treats state as data, so adversarial transcript content can move its judgment.
 */
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { API_ID, createJevProvider, jevModel, MODEL_ID, type OpenRouterKeyResolver, PROVIDER_ID } from "./pi-verdict/jev/provider.ts";
import { buildDecisionsBody, CONCERNS, extractState, USER_RULES_HEADER, VERDICT_QUESTIONS } from "./pi-verdict/jev/questions.ts";
import { streamDecisions } from "./pi-verdict/jev/stream.ts";
import {
	activeTransport,
	decisionsUrl,
	TRANSPORT_DEFAULTS,
	TRANSPORTS,
	type Transport,
	type TransportConfig,
	wireModel,
} from "./pi-verdict/jev/transport.ts";
import { type JevReason, parseJevConfidence, parseJevReason, verdictText } from "./pi-verdict/jev/verdict-text.ts";
import { notify } from "./pi-verdict/ui/notify.ts";

export {
	API_ID,
	activeTransport,
	buildDecisionsBody,
	CONCERNS,
	createJevProvider,
	decisionsUrl,
	extractState,
	type JevReason,
	MODEL_ID,
	PROVIDER_ID,
	parseJevConfidence,
	parseJevReason,
	streamDecisions,
	TRANSPORT_DEFAULTS,
	TRANSPORTS,
	type Transport,
	type TransportConfig,
	USER_RULES_HEADER,
	VERDICT_QUESTIONS,
	verdictText,
	wireModel,
};

/** omp's `registerProvider(name, config)` shape, a different and richer API than real pi's single `Provider`
 *  object. The registration exists so `ctx.modelRegistry.find()` and `hasConfiguredAuth()` resolve
 *  `typesafe/jev-latest`; it carries no stream function. */
type OmpProviderConfig = { baseUrl: string; apiKey?: string; models: ReturnType<typeof jevModel>[] };
type OmpRegisterProvider = (name: string, config: OmpProviderConfig) => void;

/** Whether the extension API belongs to omp rather than real pi; unknown hosts count as pi. Both hosts expose a
 *  same-named `registerProvider`, but pi takes a `Provider` object and omp takes `(name, config, sourceId?)`.
 *  Arity cannot tell them apart (pi's wrapper is `(providerOrName, config)` since 0.84), so the check reads what
 *  only omp's API object carries: `logger` and `typebox`. */
export function isOmpHost(pi: object): boolean {
	return "logger" in pi && "typebox" in pi;
}

/** Real pi: registers the full provider, whose auth resolver reads pi's OpenRouter login once a session starts.
 *  `hasConfiguredAuth` reads a snapshot built before that resolver exists, so `session_start` registers again to
 *  re-run the availability check (ADR-0003). */
function registerOnPi(pi: ExtensionAPI): void {
	let openRouterKey: OpenRouterKeyResolver | undefined;
	const provider = createJevProvider(async () => await openRouterKey?.());
	pi.registerProvider(provider);
	pi.on("session_start", (_event, ctx) => {
		openRouterKey = async () => (await ctx.modelRegistry.getProviderAuth("openrouter"))?.auth?.apiKey;
		pi.registerProvider(provider);
	});
}

/** omp: registers the model for selection only, and only once a credential resolves, because omp's
 *  `registerProvider` needs a truthy `apiKey` whenever `models` is given. Without one the model stays unfound and
 *  `resolveClassifier` reports it unavailable. The snapshot behind that check can lag until `session_start`
 *  refreshes it; a stale one never causes a wrong denial. */
function registerOnOmp(pi: ExtensionAPI, transport: Transport): void {
	const config = TRANSPORT_DEFAULTS[transport];
	const register = pi.registerProvider as unknown as OmpRegisterProvider; // omp's registerProvider takes (name, config), not pi's Provider
	const baseUrl = decisionsUrl(transport);
	const envKey = process.env[config.keyEnv]?.trim();
	if (envKey) register(PROVIDER_ID, { baseUrl, apiKey: envKey, models: [jevModel(transport)] });

	pi.on("session_start", async (_event, ctx) => {
		let key = envKey;
		if (!key && config.loginProvider) {
			key = await ctx.modelRegistry.getApiKeyForProvider(config.loginProvider).catch(() => undefined);
		}
		if (key) register(PROVIDER_ID, { baseUrl, apiKey: key, models: [jevModel(transport)] });
	});
}

export default function jevAdapter(pi: ExtensionAPI): void {
	if (typeof pi.registerProvider !== "function") return; // no provider API at all: inert

	if (isOmpHost(pi)) registerOnOmp(pi, activeTransport());
	else registerOnPi(pi);

	pi.on("model_select", (event, ctx) => {
		if (event.model?.provider === PROVIDER_ID) {
			notify(
				ctx.ui,
				"pi-verdict: typesafe/jev-latest is a decisions model for classifierModel only — it generates no text and cannot drive the session",
				"warning",
			);
		}
	});
}
