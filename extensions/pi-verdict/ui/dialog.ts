import type { Theme } from "@earendil-works/pi-coding-agent";
import type { JevReason } from "../../jev-adapter.ts";
import { EXPLAIN_GATE_ROLE, type ExplainGateResult } from "../explain.ts";
import { notify } from "../notify.ts";
import { serializeDialog } from "../root-ui.ts";
import type { UiContext } from "../subagent.ts";
import { errorMessage } from "../untyped.ts";

// ============================================================================
// Approve dialog
// ============================================================================

/** Terminal-injection defense for text the dialog prints verbatim: control, bidi and
 *  zero-width characters become visible `\uXXXX` escapes; `\t` and `\n` survive. */
export function displaySafe(text: string): string {
	return text
		.replace(/\r\n/g, "\n")
		.replace(
			/[\x00-\x08\x0b-\x1f\x7f-\x9f\u200b-\u200f\u2028\u2029\u202a-\u202e\u2060-\u2069\ufeff]/g,
			(c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, "0")}`,
		);
}

const MAX_DIALOG_CODE_CHARS = 4000;
const MAX_DIALOG_CODE_LINES = 40;
const MAX_DIALOG_EDIT_BLOCKS = 3;

/** One fenced code block; the fence outgrows any backtick run in the body so the body cannot close it. */
function fencedBlock(body: string, lang: string): string {
	let text = displaySafe(body);
	if (text.length > MAX_DIALOG_CODE_CHARS) {
		text = `${text.slice(0, 2400)}\n… [${text.length - MAX_DIALOG_CODE_CHARS} chars truncated] …\n${text.slice(-1600)}`;
	}
	const lines = text.split("\n");
	if (lines.length > MAX_DIALOG_CODE_LINES) {
		text = [...lines.slice(0, 30), `… [${lines.length - MAX_DIALOG_CODE_LINES} lines omitted] …`, ...lines.slice(-10)].join("\n");
	}
	const longestRun = Math.max(0, ...(text.match(/`+/g) ?? []).map((r) => r.length));
	const fence = "`".repeat(Math.max(3, longestRun + 1));
	return `${fence}${lang}\n${text}\n${fence}`;
}

/** Code view of a tool call for the approve dialog: bash `command`, write `content`, or edit
 *  `newText` blocks, as Markdown with fenced code. null → the dialog shows the one-line action. */
export function approveCodeMarkdown(
	toolName: string,
	input: Record<string, unknown>,
	langFromPath: (p: string) => string | undefined,
): { header: string; markdown: string } | null {
	if (typeof input.command === "string") {
		return { header: displaySafe(toolName), markdown: fencedBlock(input.command, "bash") };
	}
	if (typeof input.path === "string" && typeof input.content === "string") {
		return { header: displaySafe(`${toolName}: ${input.path}`), markdown: fencedBlock(input.content, langFromPath(input.path) ?? "") };
	}
	if (typeof input.path === "string" && Array.isArray(input.edits)) {
		const texts = input.edits.map((e) => (e as { newText?: unknown } | null)?.newText).filter((t): t is string => typeof t === "string");
		if (texts.length === 0) return null;
		const n = texts.length;
		const lang = langFromPath(input.path) ?? "";
		const parts: string[] = [];
		texts.slice(0, MAX_DIALOG_EDIT_BLOCKS).forEach((t, i) => {
			parts.push(`edit ${i + 1} of ${n}`, fencedBlock(t, lang));
		});
		if (n > MAX_DIALOG_EDIT_BLOCKS) parts.push(`… ${n - MAX_DIALOG_EDIT_BLOCKS} more edits not shown`);
		return { header: displaySafe(`${toolName}: ${input.path} (${n} edit${n === 1 ? "" : "s"})`), markdown: parts.join("\n\n") };
	}
	return null;
}

/** Three lines: a probability bar (allow/ask/deny cells, largest-remainder rounding), a confidence bar (fill to jev confidence, tick at the confidence floor), and the legend. */
export function renderJevBar(j: JevReason, minConfidence: number | null, width: number, theme: Pick<Theme, "fg" | "bold">): string[] {
	const cells = Math.max(10, Math.min(48, width));
	const names = ["allow", "ask", "deny"] as const;
	const colors = { allow: "success", ask: "warning", deny: "error" } as const;
	const sum = j.probabilities.allow + j.probabilities.ask + j.probabilities.deny;
	let bar: string;
	if (sum === 0) {
		bar = theme.fg("muted", "░".repeat(cells));
	} else {
		const exact = names.map((k) => (j.probabilities[k] / sum) * cells);
		const counts = exact.map(Math.floor);
		let left = cells - counts.reduce((a, b) => a + b, 0);
		const order = exact.map((e, i) => ({ i, frac: e - Math.floor(e) })).sort((a, b) => b.frac - a.frac || a.i - b.i);
		for (const { i } of order) {
			if (left <= 0) break;
			counts[i]++;
			left--;
		}
		bar = names.map((k, i) => (counts[i] > 0 ? theme.fg(colors[k], "█".repeat(counts[i])) : "")).join("");
	}
	const label = (k: (typeof names)[number]): string => {
		const s = theme.fg(colors[k], `${k} ${j.probabilities[k]}%`);
		return k === j.choice ? theme.bold(s) : s;
	};
	const filled = Math.round((Math.max(0, Math.min(100, j.confidence)) / 100) * cells);
	const tick = minConfidence === null ? -1 : Math.min(cells - 1, Math.round((minConfidence / 100) * cells));
	const runs: { kind: "fill" | "track" | "tick"; n: number }[] = [];
	for (let i = 0; i < cells; i++) {
		const kind = i === tick ? "tick" : i < filled ? "fill" : "track";
		const last = runs[runs.length - 1];
		if (last && last.kind === kind) last.n++;
		else runs.push({ kind, n: 1 });
	}
	const confBar = runs
		.map(({ kind, n }) =>
			kind === "fill"
				? theme.fg("border", "━".repeat(n))
				: kind === "track"
					? theme.fg("dim", "─".repeat(n))
					: theme.fg("text", "┃".repeat(n)),
		)
		.join("");
	const confText = minConfidence === null ? `confidence ${j.confidence}%` : `confidence ${j.confidence}% · min ${minConfidence}%`;
	const legend = [...names.map(label), theme.fg("muted", confText)].join("  ");
	return [bar, confBar, legend];
}

interface ApproveDialogSpec {
	/** dialog title */
	title: string;
	toolName: string;
	input: Record<string, unknown>;
	/** toolCallLine, shown when approveCodeMarkdown returns null */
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

/** The rich dialog that offers "No, with explanation…" and "Explain…". Every ask falls back to the plain
 *  yes/no `confirm` until it is rebuilt without a host UI import, because omp 19 refuses to load an
 *  extension that imports pi's TUI package.
 *  HACK: remove when the dialog is rebuilt (TODO(TODO.md: Restore the rich ask dialog on omp 19), step 2). */
async function pickAsk(_ui: UiContext, _spec: ApproveDialogSpec, _signal?: AbortSignal): Promise<AskChoice | undefined> {
	return undefined;
}

/** Asks the user. The rich dialog offers Yes / No / "No, with explanation…" (free text forwarded
 *  to the agent) and, when `explain` is given, "Explain…" (optional free-text question to the
 *  EXPLAIN-GATE role; the answer is shown in the re-opened dialog). Escape in a follow-up input
 *  returns to the dialog. Hosts without the rich dialog get the plain yes/no `confirm`.
 *  Dialogs are serialized process-wide (omp queues `confirm`/`select` but not `custom`), and
 *  `signal` cancels a pending or shown dialog → "aborted". With `deadlineAt` (epoch ms on the clock `now` reads) the
 *  title shows the seconds left to answer. */
export async function confirmAsk(
	ui: UiContext,
	spec: ApproveDialogSpec,
	opts: {
		signal?: AbortSignal;
		deadlineAt?: number;
		now?: () => number;
		explain?: (question: string | null) => Promise<ExplainGateResult>;
	} = {},
): Promise<AskDecision | "aborted"> {
	const { signal, deadlineAt, now = Date.now, explain } = opts;
	const dialogOpts = signal ? { signal } : undefined;
	// Computed when the dialog opens, so time spent queued behind another dialog is not shown as left.
	const titleNow = (): string =>
		deadlineAt === undefined ? spec.title : `${spec.title} (answer within ${Math.max(0, Math.ceil((deadlineAt - now()) / 1000))} s)`;
	return serializeDialog(async (): Promise<AskDecision | "aborted"> => {
		let explanation: string | undefined;
		for (;;) {
			if (signal?.aborted) return "aborted";
			const title = titleNow();
			const choice = await pickAsk(ui, { ...spec, title, explain: explain !== undefined, explanation }, signal);
			if (signal?.aborted) return "aborted";
			if (choice === undefined) {
				const ok = await ui.confirm(title, spec.fallbackMessage, dialogOpts);
				if (signal?.aborted) return "aborted";
				return ok ? { allow: true } : { allow: false };
			}
			if (choice === "yes") return { allow: true };
			if (choice === "no") return { allow: false };
			if (choice === "no-reason") {
				const text = await ui.input("Why decline? The agent will be told.", "explanation (optional)", dialogOpts);
				if (signal?.aborted) return "aborted";
				if (text === undefined) continue;
				return { allow: false, reason: text.trim() || undefined };
			}
			const question = await ui.input(
				`${EXPLAIN_GATE_ROLE}: ask a question`,
				"specific question (empty = default explanation)",
				dialogOpts,
			);
			if (signal?.aborted) return "aborted";
			if (question === undefined || explain === undefined) continue;
			ui.setStatus("explain-gate", ui.theme.fg("warning", `${EXPLAIN_GATE_ROLE}: working…`));
			try {
				const r = await explain(question.trim() || null);
				if (r.ok) explanation = r.text;
				else notify(ui, `${EXPLAIN_GATE_ROLE} failed: ${r.error}`, "warning");
			} catch (err) {
				notify(ui, `${EXPLAIN_GATE_ROLE} failed: ${errorMessage(err)}`, "warning");
			} finally {
				ui.setStatus("explain-gate", undefined);
			}
		}
	});
}
