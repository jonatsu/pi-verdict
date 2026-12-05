export const TRANSPORTS = ["openrouter", "typesafe"] as const;
export type Transport = (typeof TRANSPORTS)[number];

/** Everything that differs between transports, in one place: the decisions endpoint, the model slug it expects
 *  (OpenRouter wants the `~latest` alias, TypeSafe's own API the bare slug), the provider and auth display names,
 *  the credential sources, and the missing-key hint. `PI_VERDICT_JEV_URL` overrides either endpoint. */
export interface TransportConfig {
	/** Decisions endpoint (`PI_VERDICT_JEV_URL` overrides). */
	url: string;
	/** Model slug this endpoint expects. */
	wireModel: string;
	providerName: string;
	authName: string;
	/** Env var carrying the API key. */
	keyEnv: "OPENROUTER_API_KEY" | "TYPESAFE_API_KEY";
	/** Pi provider-auth id when a pi login exists to reuse; absent means env only. */
	loginProvider?: "openrouter";
	/** Completes "no API key resolved (…)". */
	keyHint: string;
}

export const TRANSPORT_DEFAULTS: Record<Transport, TransportConfig> = {
	openrouter: {
		url: "https://openrouter.ai/api/alpha/decisions",
		wireModel: "~typesafe/jev-latest",
		providerName: "TypeSafe (jev via OpenRouter)",
		authName: "OpenRouter credentials (reused for jev)",
		keyEnv: "OPENROUTER_API_KEY",
		loginProvider: "openrouter",
		keyHint: "openrouter login or OPENROUTER_API_KEY",
	},
	typesafe: {
		url: "https://api.typesafe.ai/v1/systemone",
		wireModel: "jev-latest",
		providerName: "TypeSafe (jev direct)",
		authName: "TYPESAFE_API_KEY",
		keyEnv: "TYPESAFE_API_KEY",
		keyHint: "TYPESAFE_API_KEY",
	},
};

/** Unknown or unset values fall back to `openrouter`. */
export function activeTransport(): Transport {
	return process.env.PI_VERDICT_JEV_TRANSPORT?.trim().toLowerCase() === "typesafe" ? "typesafe" : "openrouter";
}

export function decisionsUrl(transport: Transport = activeTransport()): string {
	return process.env.PI_VERDICT_JEV_URL?.trim() || TRANSPORT_DEFAULTS[transport].url;
}

export function wireModel(transport: Transport = activeTransport()): string {
	return TRANSPORT_DEFAULTS[transport].wireModel;
}
