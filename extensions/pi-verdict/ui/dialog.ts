import { EXPLAIN_GATE_ROLE, type ExplainGateResult } from "../explain.ts";
import type { UiContext } from "../subagent.ts";
import { errorMessage } from "../untyped.ts";
import { buildApproveDialog } from "./dialog-component.ts";
import { type ApproveDialogSpec, type AskChoice, type AskDecision, isAskChoice } from "./dialog-types.ts";
import { notify } from "./notify.ts";
import { serializeDialog } from "./root-ui.ts";

// ============================================================================
// Asking the user: the rich dialog, its fallback chain and the follow-up prompts
// ============================================================================

/** What opening the rich dialog produced: the user's choice, or no dialog (the plain confirm takes over). */
type Picked = { readonly kind: "choice"; readonly choice: AskChoice } | { readonly kind: "none" };

const NO_DIALOG: Picked = { kind: "none" };

/** One line for the user when the rich dialog broke. It carries the error's class and never its message, because a
 *  message can name a path, and notifications carry no protected-path plaintext (ADR-0002). */
function failureNotice(err: unknown): string {
	const name = err instanceof Error ? err.name : typeof err;
	return `ask dialog failed (${name}); using a plain prompt`;
}

/** Opens the rich dialog through `ui.custom`. Returns `none` when the host has no `custom`, runs no component (RPC
 *  mode resolves with undefined), rejects, or hands back something that is no choice; the caller then asks through
 *  the plain confirm. A dialog that broke warns once. `signal` closes a shown dialog through the factory's `done`,
 *  since pi's `custom` takes no signal. */
async function pickAsk(ui: UiContext, spec: ApproveDialogSpec, signal?: AbortSignal): Promise<Picked> {
	if (typeof ui.custom !== "function" || signal?.aborted) return NO_DIALOG;
	let close: ((result: AskChoice | undefined) => void) | undefined;
	let broken: unknown;
	const onAbort = (): void => close?.(undefined);
	signal?.addEventListener("abort", onAbort, { once: true });
	try {
		const result = await ui.custom<AskChoice | undefined>((tui, theme, keybindings, done) => {
			close = done;
			const onError = (err: unknown): void => {
				broken = err;
			};
			const dialog = buildApproveDialog({ tui, theme, keybindings, spec, done, onError });
			if (signal?.aborted) queueMicrotask(() => done(undefined));
			return dialog;
		});
		if (broken !== undefined) notify(ui, failureNotice(broken), "warning");
		return isAskChoice(result) ? { kind: "choice", choice: result } : NO_DIALOG;
	} catch (err) {
		// A rejected `custom` (omp RPC and print modes, a closed host, an aborted handler) is not an answer.
		if (!signal?.aborted) notify(ui, failureNotice(err), "warning");
		return NO_DIALOG;
	} finally {
		signal?.removeEventListener("abort", onAbort);
	}
}

/** The plain yes/no prompt. A host with no `confirm` cannot ask at all, so the ask is denied and the user is told. */
async function plainConfirm(ui: UiContext, title: string, message: string, signal?: AbortSignal): Promise<AskDecision | "aborted"> {
	if (typeof ui.confirm !== "function") {
		notify(ui, "no dialog available: the ask is denied", "warning");
		return { allow: false };
	}
	const ok = await ui.confirm(title, message, signal ? { signal } : undefined);
	if (signal?.aborted) return "aborted";
	return ok ? { allow: true } : { allow: false };
}

/** What a follow-up prompt decided: the ask's final answer, or a return to the dialog (Escape in the prompt). */
type FollowUp = AskDecision | "aborted" | "reopen";

/** "No, with explanation…": the user's text goes to the agent in the block reason. */
async function declineWithReason(ui: UiContext, signal?: AbortSignal): Promise<FollowUp> {
	const text = await ui.input("Why decline? The agent will be told.", "explanation (optional)", signal ? { signal } : undefined);
	if (signal?.aborted) return "aborted";
	if (text === undefined) return "reopen";
	return { allow: false, reason: text.trim() || undefined };
}

/** "Explain…": asks for an optional question, runs the EXPLAIN-GATE call and returns its text for the re-opened
 *  dialog. A failure warns and re-opens the dialog without a new explanation. */
async function explainStep(
	ui: UiContext,
	explain: (question: string | null) => Promise<ExplainGateResult>,
	signal?: AbortSignal,
): Promise<{ explanation?: string } | "aborted"> {
	const question = await ui.input(
		`${EXPLAIN_GATE_ROLE}: ask a question`,
		"specific question (empty = default explanation)",
		signal ? { signal } : undefined,
	);
	if (signal?.aborted) return "aborted";
	if (question === undefined) return {};
	ui.setStatus("explain-gate", ui.theme.fg("warning", `${EXPLAIN_GATE_ROLE}: working…`));
	try {
		const r = await explain(question.trim() || null);
		if (r.ok) return { explanation: r.text };
		notify(ui, `${EXPLAIN_GATE_ROLE} failed: ${r.error}`, "warning");
	} catch (err) {
		notify(ui, `${EXPLAIN_GATE_ROLE} failed: ${errorMessage(err)}`, "warning");
	} finally {
		ui.setStatus("explain-gate", undefined);
	}
	return {};
}

/** The options of one ask. `deadlineAt` is epoch ms on the clock `now` reads. */
export interface ConfirmAskOptions {
	readonly signal?: AbortSignal;
	readonly deadlineAt?: number;
	readonly now?: () => number;
	readonly explain?: (question: string | null) => Promise<ExplainGateResult>;
}

/** Asks the user. The rich dialog offers Yes / No / "No, with explanation…" (free text forwarded to the agent) and,
 *  when `explain` is given, "Explain…" (an optional question to the EXPLAIN-GATE role; the answer shows in the
 *  re-opened dialog). Escape in a follow-up prompt returns to the dialog. When the dialog is unavailable or breaks
 *  the plain yes/no `confirm` asks instead, and with no `confirm` either the ask is denied: no failure is an allow.
 *  Dialogs are serialized process-wide (omp queues `confirm` and `select` but not `custom`), and `signal` cancels a
 *  pending or shown dialog → "aborted". With `deadlineAt` the title shows the seconds left to answer. */
export async function confirmAsk(ui: UiContext, spec: ApproveDialogSpec, opts: ConfirmAskOptions = {}): Promise<AskDecision | "aborted"> {
	const { signal, deadlineAt, now = Date.now, explain } = opts;
	// Computed when the dialog opens, so time spent queued behind another dialog is not shown as left.
	const titleNow = (): string =>
		deadlineAt === undefined ? spec.title : `${spec.title} (answer within ${Math.max(0, Math.ceil((deadlineAt - now()) / 1000))} s)`;
	return serializeDialog(async (): Promise<AskDecision | "aborted"> => {
		let explanation: string | undefined;
		for (;;) {
			if (signal?.aborted) return "aborted";
			const title = titleNow();
			const picked = await pickAsk(ui, { ...spec, title, explain: explain !== undefined, explanation }, signal);
			if (signal?.aborted) return "aborted";
			if (picked.kind === "none") return plainConfirm(ui, title, spec.fallbackMessage, signal);
			if (picked.choice === "yes") return { allow: true };
			if (picked.choice === "no") return { allow: false };
			if (picked.choice === "no-reason") {
				const followUp = await declineWithReason(ui, signal);
				if (followUp !== "reopen") return followUp;
			} else if (explain !== undefined) {
				const step = await explainStep(ui, explain, signal);
				if (step === "aborted") return step;
				explanation = step.explanation ?? explanation;
			}
		}
	});
}
