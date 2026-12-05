import type { JevReason } from "../../jev-adapter.ts";

// ============================================================================
// Types the ask dialog's modules share
// ============================================================================

/** The part of a host theme the dialog uses. pi's `Theme` and omp's `ExtensionTheme` both satisfy it. Every color
 *  name the dialog passes exists in both themes: omp's `fg` throws on an unknown name. */
export interface DialogTheme {
	fg(color: string, text: string): string;
	bold(text: string): string;
}

/** What `confirmAsk` shows. */
export interface ApproveDialogSpec {
	/** dialog title */
	title: string;
	toolName: string;
	input: Record<string, unknown>;
	/** toolCallLine, shown when `approveCodeMarkdown` returns null */
	action: string;
	/** "Classifier opinion: …" / "Rule: …" / "Fail-closed: …" / protected-path reason */
	reasonLine: string;
	/** protected path only: rendered as "Protected path: <detail>" */
	detail?: string;
	/** "Allow execution?" | "Allow this access?" */
	question: string;
	jev: JevReason | null;
	/** confidence floor (classifierMinConfidence) drawn as a tick on the jev confidence bar; null = floor off */
	minConfidence: number | null;
	/** exact plain-text confirm() message used when the rich dialog is unavailable */
	fallbackMessage: string;
	/** offer the "Explain…" option (EXPLAIN-GATE role) */
	explain?: boolean;
	/** latest EXPLAIN-GATE answer, rendered between the reason and the options */
	explanation?: string;
}

/** What the dialog resolves with: the two plain answers, or a request for follow-up input. */
export type AskChoice = "yes" | "no" | "no-reason" | "explain";

/** Interactive ask outcome. `reason` is the user's own explanation of a decline (forwarded to the agent). */
export type AskDecision = { allow: true } | { allow: false; reason?: string };

/** The labels of the choices, in the order they are offered (`explain` only when the spec asks for it). */
export const ASK_LABELS: Readonly<Record<AskChoice, string>> = {
	yes: "Yes",
	no: "No",
	"no-reason": "No, with explanation…",
	explain: "Explain… (optional question)",
};

/** Whether a value a host handed back is one of the dialog's choices. */
export function isAskChoice(value: unknown): value is AskChoice {
	return typeof value === "string" && Object.hasOwn(ASK_LABELS, value);
}

/** The choices a spec offers, in display order. */
export function choicesFor(spec: Pick<ApproveDialogSpec, "explain">): readonly AskChoice[] {
	return spec.explain ? ["yes", "no", "no-reason", "explain"] : ["yes", "no", "no-reason"];
}
