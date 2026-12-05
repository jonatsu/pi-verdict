import type { ExtensionContext } from "@earendil-works/pi-coding-agent";
import type { AdjudicateEnv } from "../../extensions/pi-verdict/index.ts";
import type { ModelChoice } from "../../extensions/pi-verdict/model-call.ts";

/** A model the fake host knows: the gate reads only its `id` (and `api`, which a test leaves out). */
interface FakeModel {
	id: string;
}

// Safe: the fake `complete` never reads the model, and the gate reads only the fields the test sets.
const asModel = (model: FakeModel): NonNullable<ExtensionContext["model"]> => model as NonNullable<ExtensionContext["model"]>;

/** A minimal environment to drive `adjudicate` directly: a fake `complete` that always answers `text`, and a host
 *  with an empty branch. It sets no `hostKind`, so a caller that needs a host kind adds one. */
export function adjudicateEnv(
	overrides: {
		text?: string;
		hasUI?: boolean;
		model?: FakeModel;
		failModel?: boolean;
		fallback?: { model: FakeModel; thinking: "off" };
	} = {},
): Omit<AdjudicateEnv, "hostKind"> {
	const { fallback } = overrides;
	const fallbackChoice: ModelChoice = fallback === undefined ? null : { model: asModel(fallback.model), thinking: fallback.thinking };
	return {
		cwd: "/proj",
		hasUI: overrides.hasUI ?? true,
		getModel: () => (overrides.failModel ? null : { model: asModel(overrides.model ?? { id: "mock/glm" }), thinking: "off" as const }),
		complete: async () => ({
			content: [{ type: "text", text: overrides.text ?? "<verdict>allow</verdict> ok" }],
			stopReason: "stop",
		}),
		host: { getBranch: () => [], getSessionId: () => "s1" },
		signal: undefined,
		getFallbackModel: fallback === undefined ? undefined : () => fallbackChoice,
	};
}
